//! The lb's nvrpc/1 client session to nv-stx-storage over `<runtime_dir>/storage/rpc.sock` (WP-D0-16 P5-3c-2; plan
//! `PLANS/implementation/notes/WP-D0-16-P5-3c-lb-ready.md` §0 and P5-3c-2). Built only with `bed-file-identity`: a
//! production build has no service identity to dial with and refuses to start the client (exit 78, XO D-R3).
//!
//! In order (SEAM-08 §3.6 rules 8-15 through `machine::Session`, never re-implemented; SEAM-13 §3.14, §3.15, §3.15a):
//! 1. connect, retrying until the start budget ([`START_BUDGET`]) runs out;
//! 2. `SO_PEERCRED`: storage runs as the lb's own, mapped uid (XO D-R3, bed only), else close with no byte sent;
//! 3. HELLO: role `Lb`, the agreed feature offer, the lb's admission decision and `admission_ref`, a fresh nonce, a fresh
//!    `cap_key_share`, its certificate chain, no proof;
//! 4. HELLO_ACK within the budget: `decode_hello_ack`, `validate_hello_ack`, then storage's identity: its chain to the
//!    lb's trust bundle (serverAuth), its decision (§3.10 rule 2, bound to that leaf, role `Storage`, named by its
//!    `admission_ref`), its proof (`transcript_v1`, `signer_side` 2, storage's `SO_PEERCRED`), then `negotiate_hello`;
//! 5. the session capability key (`SessionCapKey::derive_uds`), then HELLO_FINISH with the lb's proof (`signer_side` 1,
//!    its own credentials), then `hello_verified`: Ready;
//! 6. [`hold`]: PING, PONG and liveness through the machine until the session is lost (exit 75) or the lb stops (GOAWAY,
//!    exit 0).
//!
//! A refusal of storage's identity or of its frames sends one SESSION_ERROR and ends the session. A connection reset is
//! classified only after every frame still buffered has been fed to the machine, so a SESSION_ERROR storage sent before
//! it closed wins over the bare reset (storage lane, #576). The receive buffer is wiped after every frame; the
//! capability and permit keys are zeroized on drop. Logs carry rule names, codes and identifiers, never bytes.

use std::future::Future;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{CapKeyShare, SessionCapKey};
use nv_stx_errors::{ErrorCode, NvStxError, auz, err, id as id_codes, registry};
use nv_stx_identity::decision::{DecisionKind, VerifyContext, verify_decision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{
    self, DEFAULT_MAX_FRAME_BODY, DecodeLimits, Disposition, FrameHeader, FrameType, HEADER_LEN,
};
use nv_stx_rpc::hello::{self, LocalHello, Negotiated, Transport, ValidHelloAck};
use nv_stx_rpc::machine::{Action, GoAwayReason, Phase, Session, SessionConfig, session_error_for};
use nv_stx_rpc::permit::PermitKey;
use nv_stx_rpc::proto;
use nv_stx_rpc::session::{Limits, Offer, Side, Versions};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_transport::local_ipc::peer::PeerCred;
use nv_stx_transport::local_ipc::seqpacket::{self, SeqpacketError, SeqpacketSocket};
use nv_stx_types::topology::ServiceRole;
use prost::Message as _;
use rustls::RootCertStore;
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, SignatureVerificationAlgorithm, UnixTime};
use zeroize::{Zeroize as _, Zeroizing};

use crate::admission::{self, BedIdentity, PEER_AUDIENCE, SERVICE_KEY_NAME};
use crate::config::{LbConfig, LbConfigError, Topology, UidView, field, process_uids};

/// The start budget (plan §0, M6): connecting and the whole handshake together. A constant, not a SEAM-19 tunable (no
/// key is defined for it): the role unit sets no `TimeoutStartSec`, so systemd's default bounds the start from outside,
/// and the HELLO_ACK wait is also bounded by SEAM-08 `rpc.hello_timeout_ms` through `Session::poll`.
pub(crate) const START_BUDGET: Duration = Duration::from_secs(20);
/// How long the lb waits between connection attempts while storage is not yet listening.
const CONNECT_RETRY: Duration = Duration::from_millis(200);
/// The session timer's tick: the hello timeout, liveness PINGs and the drain budget run on it.
const TICK: Duration = Duration::from_millis(250);
/// SEAM-08 §3.25 `rpc.max_streams_per_session` default.
const MAX_STREAMS: u32 = 1_024;
/// Control-event credits granted per stream (as storage grants; no stream carries events before P5-3d).
const INITIAL_EVENT_CREDITS: u32 = 16;
/// SEAM-13 §3.15a: until a `TrustBundle` exists, both sides of a bed session send and sign with generation 1.
const BED_TRUST_BUNDLE_GENERATION: u64 = 1;
/// SEAM-11 OD-TOP-02: the lb's per-process instance generation in the bed.
const BED_INSTANCE_GENERATION: u64 = 1;
/// The largest trust-bundle file read.
const TRUST_BUNDLE_CAP: usize = 64 * 1024;
/// At most this many buffered frames are read after a connection reset.
const DRAIN_MAX_FRAMES: usize = 64;
/// How long one read after a reset may wait (the peer is gone, so the queue answers at once).
const DRAIN_WAIT: Duration = Duration::from_millis(200);
/// The clock the HELLO_ACK check reads, named in its log lines (SEAM-13 §3.15a "Bed-only exception").
const CLOCK_SOURCE: &str = admission::CLOCK_SOURCE;

/// What the start of a session may vary: the product uses [`StartParams::default`]; tests shorten the budget or give
/// another view of this process's uid (the same seam the configuration's key-file check uses).
#[derive(Clone, Copy)]
pub(crate) struct StartParams {
    /// The start budget.
    pub(crate) budget: Duration,
    /// SEAM-08 §3.25 session tunables (defaults).
    pub(crate) session: SessionConfig,
    /// This process's `(uid, overflow uid)` view, for the admission files and the peer's uid.
    pub(crate) uids: UidView,
}

impl Default for StartParams {
    fn default() -> StartParams {
        StartParams {
            budget: START_BUDGET,
            session: SessionConfig::default(),
            uids: process_uids,
        }
    }
}

/// The session's inputs from the configuration, read before anything connects (a refusal is exit 78).
pub(crate) struct Inputs {
    /// `<runtime_dir>/storage/rpc.sock`, exactly as configured: its bytes enter both transport bindings (§3.14).
    path: PathBuf,
    /// The trust anchors of `identity.files.trust_bundle`.
    anchors: RootCertStore,
    /// The HELLO topology labels.
    topology: Topology,
}

impl core::fmt::Debug for Inputs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Inputs")
            .field("path", &self.path)
            .field("anchors", &self.anchors.len())
            .field("topology", &self.topology)
            .finish()
    }
}

impl Inputs {
    /// Reads the trust bundle (a regular file, no symlink, at most 64 KiB, PEM certificates, each a trust anchor).
    ///
    /// # Errors
    /// A field refusal of `identity.files.trust_bundle`.
    pub(crate) fn load(cfg: &LbConfig) -> Result<Inputs, LbConfigError> {
        Inputs::read(
            cfg.storage_rpc_socket(),
            &cfg.identity.trust_bundle,
            cfg.topology.clone(),
        )
    }

    /// [`Inputs::load`] from its parts.
    fn read(
        path: PathBuf,
        trust_bundle: &std::path::Path,
        topology: Topology,
    ) -> Result<Inputs, LbConfigError> {
        const K: &str = "identity.files.trust_bundle";
        let (f, _) = admission::open_regular(trust_bundle, K)?;
        let pem = admission::read_bounded(f, TRUST_BUNDLE_CAP, K, "larger than 65536 bytes")?;
        let mut anchors = RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(&pem) {
            let c = c.map_err(|_| field(K, "not a PEM certificate bundle"))?;
            anchors
                .add(c)
                .map_err(|_| field(K, "holds a certificate that is not a valid trust anchor"))?;
        }
        if anchors.is_empty() {
            return Err(field(K, "holds no certificate"));
        }
        Ok(Inputs {
            path,
            anchors,
            topology,
        })
    }
}

/// Why the session could not be established, or ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SessionError {
    /// No connection to storage's socket within the start budget.
    Connect,
    /// The peer's credentials could not be read, or this process's own uid view is unreadable or unmapped.
    PeerCred(&'static str),
    /// XO D-R3: storage runs as another uid than the lb.
    PeerUid {
        /// The peer's uid, as `SO_PEERCRED` reports it.
        peer: u32,
    },
    /// The HELLO_ACK did not arrive within the start budget or `rpc.hello_timeout_ms`, or liveness failed.
    Timeout,
    /// A packet larger than the receive buffer: the kernel consumed it, one frame is gone, the session is over.
    Truncated {
        /// The packet's full length.
        len: usize,
    },
    /// The socket failed (a send or receive error, or a reset with no SESSION_ERROR buffered).
    Transport(&'static str),
    /// Storage closed the connection without a SESSION_ERROR.
    Closed,
    /// A GOAWAY drained the session to empty.
    Drained,
    /// Storage broke the protocol; the lb sent a SESSION_ERROR with `status`.
    Protocol {
        /// The status sent.
        status: RpcStatus,
        /// The rule broken.
        rule: &'static str,
    },
    /// Storage's identity was refused; the lb sent SESSION_ERROR `FAILED` with `code`.
    Identity {
        /// The rule broken.
        rule: &'static str,
        /// The SEAM-13 (or SEAM-14) code sent.
        code: ErrorCode,
    },
    /// Storage ended the session with a SESSION_ERROR.
    Peer {
        /// Its `RpcStatus` (`None` for an unknown number).
        status: Option<RpcStatus>,
        /// The code the lb acts on (SEAM-20's decoder).
        code: ErrorCode,
        /// The raw wire code.
        wire_code: u32,
    },
    /// A local failure (the CSPRNG, the key share, the lb's own proof): exit 70.
    Local(&'static str),
}

/// SEAM-19 L553: temporary failure, restart allowed (plan §0: no or lost session).
pub(crate) const EXIT_TEMPFAIL: u8 = 75;
/// SEAM-19 L553: internal error.
pub(crate) const EXIT_SOFTWARE: u8 = 70;

impl SessionError {
    /// The exit status (plan §0): 70 for a local failure, 75 for every session that could not form or was lost, never
    /// 69 (SEAM-19 reserves it for an unsupported platform, which `RestartPreventExitStatus` never restarts).
    pub(crate) fn exit_code(&self) -> u8 {
        match self {
            SessionError::Local(_) => EXIT_SOFTWARE,
            _ => EXIT_TEMPFAIL,
        }
    }

    /// A stable class name for the log line.
    pub(crate) fn class(&self) -> &'static str {
        match self {
            SessionError::Connect => "connect",
            SessionError::PeerCred(_) => "peer_cred",
            SessionError::PeerUid { .. } => "peer_uid",
            SessionError::Timeout => "timeout",
            SessionError::Truncated { .. } => "truncated",
            SessionError::Transport(_) => "transport",
            SessionError::Closed => "closed",
            SessionError::Drained => "drained",
            SessionError::Protocol { .. } => "protocol",
            SessionError::Identity { .. } => "identity",
            SessionError::Peer { .. } => "peer_error",
            SessionError::Local(_) => "local",
        }
    }

    /// Logs the end of the session (SEAM-18 fields; no bytes).
    pub(crate) fn log(&self, when: &'static str) {
        match self {
            SessionError::Identity { rule, code } => tracing::error!(
                phase = when,
                class = self.class(),
                rule,
                code = %code,
                clock = CLOCK_SOURCE,
                "storage session refused: storage's identity"
            ),
            SessionError::Peer {
                status,
                code,
                wire_code,
            } => tracing::error!(
                phase = when,
                class = self.class(),
                status = status.map(RpcStatus::name),
                code = %code,
                wire_code,
                "storage session ended by storage's SESSION_ERROR"
            ),
            SessionError::Protocol { status, rule } => tracing::error!(
                phase = when,
                class = self.class(),
                status = status.name(),
                rule,
                "storage session ended: protocol"
            ),
            SessionError::PeerUid { peer } => tracing::error!(
                phase = when,
                class = self.class(),
                peer_uid = peer,
                "storage session refused: the peer is not the lb's uid (XO D-R3)"
            ),
            SessionError::Truncated { len } => tracing::error!(
                phase = when,
                class = self.class(),
                len,
                "storage session ended: a packet over the frame bound"
            ),
            SessionError::PeerCred(why)
            | SessionError::Transport(why)
            | SessionError::Local(why) => {
                tracing::error!(
                    phase = when,
                    class = self.class(),
                    why,
                    "storage session ended"
                )
            }
            SessionError::Connect
            | SessionError::Timeout
            | SessionError::Closed
            | SessionError::Drained => {
                tracing::error!(phase = when, class = self.class(), "storage session ended")
            }
        }
    }
}

/// What the reader thread passes to the session.
enum Rx {
    /// One packet, exactly as received (wiped when dropped).
    Packet(Zeroizing<Vec<u8>>),
    /// `ECONNRESET`: the reader goes on reading the frames still buffered.
    Reset,
    /// A packet larger than the current buffer (its full length); the kernel consumed it.
    Truncated(usize),
    /// EOF.
    Closed,
    /// Any other receive error; the reader has stopped.
    Failed,
}

/// The connected socket and its reader thread (plan P5-3c-2 "Async integration", option (ii)): the helper's socket is
/// blocking, and tokio 1.53's `AsyncFd` registration is `unsafe` (this crate is `forbid(unsafe_code)`), so one thread
/// per session does the blocking `recv` and hands each packet to the runtime over a bounded channel; no runtime thread
/// ever blocks in `recv`. Sends run on tokio's blocking pool, bounded by `SO_SNDTIMEO`.
struct Sock {
    sock: Arc<SeqpacketSocket>,
    rx: tokio::sync::mpsc::Receiver<Rx>,
    /// The receive buffer the reader uses: one byte over a full frame at the session's current limits.
    want: Arc<AtomicUsize>,
}

/// The reader's receive timeout: how often a blocked `recv` re-checks whether the session is still listening.
const READ_SLICE: Duration = Duration::from_secs(1);
/// A send to a peer that does not read never blocks a pool thread longer than this.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);
/// Packets queued between the reader and the session.
const RX_QUEUE: usize = 16;

impl Sock {
    fn new(s: SeqpacketSocket, buf_len: usize) -> std::io::Result<Sock> {
        use rustix::net::sockopt::{Timeout, set_socket_timeout};
        set_socket_timeout(&s, Timeout::Recv, Some(READ_SLICE))?;
        set_socket_timeout(&s, Timeout::Send, Some(SEND_TIMEOUT))?;
        let sock = Arc::new(s);
        let want = Arc::new(AtomicUsize::new(buf_len));
        let (tx, rx) = tokio::sync::mpsc::channel(RX_QUEUE);
        let (s2, w2) = (Arc::clone(&sock), Arc::clone(&want));
        std::thread::Builder::new()
            .name("lb-storage-rx".into())
            .spawn(move || reader(&s2, &w2, &tx))?;
        Ok(Sock { sock, rx, want })
    }

    fn inner(&self) -> &SeqpacketSocket {
        &self.sock
    }

    /// The reader takes a new size at its next receive, so a receive already blocked keeps the old buffer. Today the
    /// two are equal (the lb offers `DEFAULT_MAX_FRAME_BODY`, PRE_HELLO's bound); P5-3d, if it offers a larger
    /// `max_frame_body`, must size the reader for it before Ready, or the first large frame is `Truncated`.
    fn set_buf_len(&self, n: usize) {
        self.want.store(n, Ordering::Relaxed);
    }

    /// The next event; a reader that is gone is `Failed`. Cancel-safe (an mpsc receive).
    async fn recv(&mut self) -> Rx {
        self.rx.recv().await.unwrap_or(Rx::Failed)
    }

    async fn send(&self, packet: Zeroizing<Vec<u8>>) -> Result<(), SeqpacketError> {
        let s = Arc::clone(&self.sock);
        tokio::task::spawn_blocking(move || s.send(&packet))
            .await
            .unwrap_or_else(|_| {
                Err(SeqpacketError::Io(std::io::Error::other(
                    "the send task did not finish",
                )))
            })
    }
}

/// The reader thread: blocking `recv`s into a buffer sized by `want`, each packet copied out (and the buffer wiped)
/// for the session. A reset does not stop it, so the frames storage sent before it closed still arrive after the
/// `Reset` (storage lane, #576). Once the session has closed its end of the channel, the reader discards what is still
/// queued (bounded), so storage reads the lb's last frame rather than a reset, then stops.
fn reader(sock: &SeqpacketSocket, want: &AtomicUsize, tx: &tokio::sync::mpsc::Sender<Rx>) {
    let mut buf = Zeroizing::new(Vec::new());
    let mut discarded = 0usize;
    loop {
        let n = want.load(Ordering::Relaxed);
        if buf.len() != n {
            buf.zeroize();
            *buf = vec![0u8; n];
        }
        let ev = match sock.recv(&mut buf[..]) {
            Ok(k) => {
                let p = Zeroizing::new(buf.get(..k).unwrap_or_default().to_vec());
                if let Some(b) = buf.get_mut(..k) {
                    // SEAM-08 INV-RPC-19: no frame (a HELLO_ACK carries the permit key) stays in the reader's buffer
                    b.zeroize();
                }
                Rx::Packet(p)
            }
            Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(SeqpacketError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if tx.is_closed() {
                    break;
                }
                continue;
            }
            Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                Rx::Reset
            }
            // SEAM-08 INV-RPC-28: a frame over the bound is refused, never cut short
            Err(SeqpacketError::Truncated { len }) => Rx::Truncated(len),
            Err(SeqpacketError::Closed) => {
                let _ = tx.blocking_send(Rx::Closed);
                break;
            }
            Err(SeqpacketError::Io(_)) => {
                let _ = tx.blocking_send(Rx::Failed);
                break;
            }
        };
        if tx.is_closed() || tx.blocking_send(ev).is_err() {
            discarded = discarded.saturating_add(1);
            if discarded > DRAIN_MAX_FRAMES {
                break;
            }
        }
    }
    buf.zeroize();
}

/// The lb's own HELLO offer, fixed in code (agreed with storage, #576): `CORE_V1` required, and only it, so a storage
/// build without one of the other bits still forms a session; supported `CORE_V1`, `TRANSPORT_LOCAL_OWNED`,
/// `PERMIT_SHA256` and `META_POLICY_STATE`.
pub(crate) fn local_hello() -> Option<LocalHello> {
    let supported = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
        .with(Feature::META_POLICY_STATE);
    let required = FeatureSet::EMPTY.with(Feature::CORE_V1);
    Some(LocalHello {
        role: ServiceRole::Lb,
        versions: Versions {
            major_min: 1,
            major_max: 1,
            minor: 0,
        },
        offer: Offer::new(supported, required).ok()?,
        limits: Limits {
            max_frame_body: DEFAULT_MAX_FRAME_BODY,
            max_streams: MAX_STREAMS,
            initial_event_credits: INITIAL_EVENT_CREDITS,
        },
    })
}

/// The bed's system clock as Unix milliseconds and webpki time (SEAM-13 §3.15a "Bed-only exception, time at
/// HELLO_ACK"; this module exists only in a `bed-file-identity` build).
fn bed_clock() -> Result<(u64, UnixTime), SessionError> {
    // SEAM-13 INV-ID-56: the system clock stands in for SEAM-06 TrustedTime only in a bed build, named in the log
    let ms = admission::system_now_ms().map_err(|_| SessionError::Local("system clock"))?;
    Ok((ms, UnixTime::since_unix_epoch(Duration::from_millis(ms))))
}

/// The signature algorithms a service chain may use: ECDSA P-256 and P-384 on aws-lc-rs (as SEAM-13's KMS profile).
fn chain_algorithms() -> Vec<&'static dyn SignatureVerificationAlgorithm> {
    let wanted = [
        rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
        rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
    ];
    rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .mapping
        .iter()
        .filter(|(s, _)| wanted.contains(s))
        .flat_map(|(_, algs)| algs.iter().copied())
        .collect()
}

/// SEAM-13 §3.15 checks 1 and 2 for storage's HELLO_ACK chain (leaf first, as field 20 carries it): it verifies to one
/// of the lb's trust anchors at `now` with serverAuth (the acceptor's usage). Returns the leaf; a chain outside its
/// validity at `now` is `ID_CERT_EXPIRED` (check 2), any other failure `ID_CERT_CHAIN_INVALID` (check 1).
fn chain_to_bundle<'a>(
    chain: &'a [Vec<u8>],
    anchors: &RootCertStore,
    now: UnixTime,
) -> Result<CertificateDer<'a>, IdRefusal> {
    use rustls::CertificateError as C;
    let invalid = (
        "storage's certificate chain does not verify to the trust bundle",
        registered(IdCode::CertChainInvalid),
    );
    let certs: Vec<CertificateDer<'a>> = chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    let (leaf, intermediates) = certs.split_first().ok_or(invalid)?;
    let parsed = rustls::server::ParsedCertificate::try_from(leaf).map_err(|_| invalid)?;
    match rustls::client::verify_server_cert_signed_by_trust_anchor(
        &parsed,
        anchors,
        intermediates,
        now,
        &chain_algorithms(),
    ) {
        Ok(()) => Ok(leaf.clone()),
        Err(rustls::Error::InvalidCertificate(
            C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. },
        )) => Err((
            // nv-stx-identity's IdCode has no ID_CERT_EXPIRED variant; the registered SEAM-13 code is used directly
            "storage's certificate chain is outside its validity on the bed clock",
            id_codes::ID_CERT_EXPIRED,
        )),
        Err(_) => Err(invalid),
    }
}

/// Storage, as verified at HELLO_ACK.
struct VerifiedStorage {
    /// The DER SPKI of its leaf, for its proof.
    spki: Vec<u8>,
    /// Its transcript endpoint: node and role from the verified decision, instance generation from its HELLO.
    endpoint: Endpoint,
    /// Its decision's id and generation, for the log.
    admission_id: [u8; 16],
    admission_generation: u64,
    not_after_ms: u64,
}

/// A refusal of storage's identity: the rule and the SEAM-13 code.
type IdRefusal = (&'static str, ErrorCode);

fn registered(code: IdCode) -> ErrorCode {
    // SEAM-20 INV-ERR-02: the SEAM-13 code as registered (schemas/errors/id.v1.toml), never a literal
    registry::lookup_name(code.as_str())
        .map(registry::CodeEntry::code)
        .unwrap_or(err::ERR_INTERNAL)
}

/// SEAM-13 §3.15 checks 1 and 5 (with §3.15a's bed context) on storage's HELLO_ACK, first failure wins.
fn verify_storage(
    ack: &ValidHelloAck,
    me: &BedIdentity,
    anchors: &RootCertStore,
    now: (u64, UnixTime),
) -> Result<VerifiedStorage, IdRefusal> {
    let h = &ack.hello;
    // SEAM-13 INV-ID-56: until a TrustBundle exists both sides of a bed session run on generation 1 (§3.15a); the
    // chain below is judged against that bundle only, so another generation is refused, never taken from the message
    if h.trust_bundle_generation.get() != BED_TRUST_BUNDLE_GENERATION {
        return Err((
            "storage's trust_bundle_generation is not the bed's 1",
            registered(IdCode::CertChainInvalid),
        ));
    }
    // SEAM-08 INV-RPC-18: a local session authenticates the peer's service identity: storage's chain verifies to the
    // lb's own trust bundle (SEAM-13 §3.15 check 1), serverAuth
    let leaf = chain_to_bundle(&h.service_cert_chain, anchors, now.1)?;
    let spki = peer_binding::leaf_spki(leaf.as_ref()).ok_or((
        "storage's leaf certificate does not parse",
        registered(IdCode::CertChainInvalid),
    ))?;
    let members = me.signers.member_keys();
    // SEAM-13 INV-ID-56: a bed has no revocation feed (§3.15a)
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: me.signers.trust_domain(),
        cluster_id: *me.signers.cluster_id(),
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms: now.0,
        member_keys: &members,
        require_production: false,
        is_revoked: &never,
        // SEAM-13 INV-ID-08: storage's decision must bind the key of the leaf it presented
        presented_spki_sha256: peer_binding::leaf_spki_sha256(leaf.as_ref()),
    };
    let v = verify_decision(&h.admission_result, &ctx)
        .map_err(|e| (crate::admission::decision_rule(e), registered(e.code())))?;
    drop(members);
    let svc = v.decision.service.as_ref().ok_or((
        "storage's decision is not a service decision",
        registered(IdCode::AdmissionMissing),
    ))?;
    // SEAM-08 INV-RPC-18: the peer's admitted role (decision key 31) is Storage, as its HELLO says
    if h.role != ServiceRole::Storage || svc.role != u64::from(ServiceRole::Storage.code()) {
        // nv-stx-identity's IdCode has no ID_ROLE_MISMATCH variant; the registered SEAM-13 code is used directly
        return Err((
            "storage's decision does not admit the storage role",
            id_codes::ID_ROLE_MISMATCH,
        ));
    }
    let c = &v.decision.common;
    let r = &h.admission_ref;
    // SEAM-13 INV-ID-08: the HELLO admission_ref names that decision (§3.15 check 5)
    if r.admission.as_bytes() != &c.admission_id
        || r.generation.get() != c.generation
        || r.service.node.as_bytes() != &c.node_id
    {
        return Err((
            "storage's admission_ref does not name its decision",
            registered(IdCode::AdmissionMissing),
        ));
    }
    Ok(VerifiedStorage {
        spki,
        // SEAM-13 INV-ID-55: the acceptor endpoint comes from the verified decision, never from the unverified HELLO
        endpoint: Endpoint {
            node_id: c.node_id,
            role: ServiceRole::Storage.code(),
            instance_generation: h.instance.generation.get(),
        },
        admission_id: c.admission_id,
        admission_generation: c.generation,
        not_after_ms: c.not_after_ms,
    })
}

/// The bed's `SO_PEERCRED` rule (XO D-R3): storage runs as this process's own, mapped uid; returns its pid as `u32`.
fn check_peer(cred: PeerCred, uids: UidView) -> Result<u32, SessionError> {
    let (me, overflow) =
        uids("storage peer").map_err(|_| SessionError::PeerCred("this process's uid view"))?;
    // SEAM-09 OD-TR-05: bed-only deviation (XO D-R3): lb and storage run as one uid, not distinct service uids; an
    // unmapped uid cannot be told apart from any other, so it admits no peer (fail closed)
    if me == overflow {
        return Err(SessionError::PeerCred(
            "this process's uid is unmapped; the peer cannot be told apart",
        ));
    }
    if cred.uid != me {
        return Err(SessionError::PeerUid { peer: cred.uid });
    }
    u32::try_from(cred.pid).map_err(|_| SessionError::PeerCred("the peer's pid"))
}

/// One connection's session state.
struct Conn {
    sock: Sock,
    session: Session,
    started: Instant,
    /// The frame being processed (wiped after use, and when replaced or dropped).
    buf: Zeroizing<Vec<u8>>,
}

/// One byte over a full frame at `limits` (the helper refuses a larger packet as truncated).
fn buffer_len(limits: DecodeLimits) -> usize {
    HEADER_LEN
        .saturating_add(usize::try_from(limits.body_bound()).unwrap_or(0))
        .saturating_add(1)
}

impl Conn {
    fn new(sock: Sock, session: Session) -> Conn {
        Conn {
            sock,
            session,
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
        }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// Sizes the reader's receive buffer for the machine's current limits (PRE_HELLO before Ready), plus one byte.
    fn size_buffer(&mut self) {
        self.sock
            .set_buf_len(buffer_len(self.session.decode_limits()));
    }

    /// Wipes the first `n` bytes of the receive buffer (SEAM-08 INV-RPC-19; the owed META-4 A2).
    fn wipe(&mut self, n: usize) {
        if let Some(b) = self.buf.get_mut(..n) {
            b.zeroize();
        }
    }

    fn body(&self, n: usize) -> &[u8] {
        self.buf.get(HEADER_LEN..n).unwrap_or_default()
    }

    async fn send_frame(&self, header: &FrameHeader, body: &[u8]) -> Result<(), SessionError> {
        let mut packet = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(body.len())));
        packet.extend_from_slice(&header.encode());
        packet.extend_from_slice(body);
        self.sock
            .send(packet)
            .await
            .map_err(|_| SessionError::Transport("send"))
    }

    /// A SESSION_ERROR after the machine has closed (it then builds none): without the operator fields (SEAM-20
    /// INV-ERR-05), best effort.
    async fn send_session_error(&self, status: RpcStatus, error: &NvStxError) {
        let mut wire = error.to_status();
        // SEAM-20 INV-ERR-05: operator detail never reaches a lower-trust audience
        wire.guard.clear();
        wire.origin.clear();
        wire.vendor.clear();
        let body = proto::SessionError {
            status: status.to_wire(),
            error: Some(wire.into()),
        }
        .encode_to_vec();
        let Ok(len) = u32::try_from(body.len()) else {
            return;
        };
        if let Ok(h) = FrameHeader::new(FrameType::SessionError, 0, 0, len, DecodeLimits::PRE_HELLO)
        {
            let _ = self.send_frame(&h, &body).await;
        }
    }

    /// Ends the session with the machine's SESSION_ERROR (`[Send, Close]`) and returns `e`.
    async fn refuse(
        &mut self,
        status: RpcStatus,
        code: ErrorCode,
        e: SessionError,
    ) -> SessionError {
        let actions = self
            .session
            .session_error(status, &NvStxError::builder(code).build());
        for a in actions {
            if let Action::Send { header, body } = a {
                let _ = self.send_frame(&header, &body).await;
            }
        }
        e
    }

    async fn refuse_identity(&mut self, (rule, code): IdRefusal) -> SessionError {
        self.refuse(
            RpcStatus::Failed,
            code,
            SessionError::Identity { rule, code },
        )
        .await
    }

    async fn refuse_hello(&mut self, e: hello::HelloError) -> SessionError {
        let status = e.status();
        let code = session_error_for(status).code();
        self.refuse(
            status,
            code,
            SessionError::Protocol {
                status,
                rule: e.name(),
            },
        )
        .await
    }

    /// Executes the machine's actions; the first that ends the session is returned as its error.
    async fn run_actions(&mut self, actions: Vec<Action>) -> Result<(), SessionError> {
        for a in actions {
            match a {
                Action::Send { header, body } => self.send_frame(&header, &body).await?,
                Action::Close { status } => {
                    return Err(match status {
                        RpcStatus::Ok => SessionError::Drained,
                        RpcStatus::DeadlineExceeded => {
                            self.send_session_error(status, &session_error_for(status))
                                .await;
                            SessionError::Timeout
                        }
                        _ => {
                            self.send_session_error(status, &session_error_for(status))
                                .await;
                            SessionError::Protocol {
                                status,
                                rule: "the session machine closed the session",
                            }
                        }
                    });
                }
                Action::PeerError { status, error } => {
                    return Err(SessionError::Peer {
                        status,
                        code: error.code,
                        wire_code: error.wire_code,
                    });
                }
                // no stream of the lb's exists before P5-3d, so nothing is reselected or reconciled
                Action::Unprocessed(_) | Action::Abandoned(_) => {}
            }
        }
        Ok(())
    }

    /// Waits for one frame, running the session timer on every tick. A receive error ends the session; a reset is
    /// classified only after the frames still buffered have been fed to the machine ([`Conn::drain_after_reset`]).
    async fn recv_frame(&mut self) -> Result<(FrameHeader, usize), SessionError> {
        loop {
            let got = tokio::select! {
                r = self.sock.recv() => Some(r),
                () = tokio::time::sleep(TICK) => None,
            };
            let n = match got {
                None => {
                    let actions = self.session.poll(self.now());
                    self.run_actions(actions).await?;
                    continue;
                }
                Some(Rx::Packet(p)) => {
                    // the previous frame's copy is wiped as it is replaced
                    self.buf = p;
                    self.buf.len()
                }
                Some(Rx::Truncated(len)) => {
                    // SEAM-08 INV-RPC-28: a frame over the bound; the kernel consumed it, so the session is over
                    self.send_session_error(
                        RpcStatus::ProtocolViolation,
                        &session_error_for(RpcStatus::ProtocolViolation),
                    )
                    .await;
                    return Err(SessionError::Truncated { len });
                }
                Some(Rx::Closed) => return Err(SessionError::Closed),
                Some(Rx::Reset) => return Err(self.drain_after_reset().await),
                Some(Rx::Failed) => return Err(SessionError::Transport("recv")),
            };
            let limits = self.session.decode_limits();
            let decoded = frame::decode_datagram(self.buf.get(..n).unwrap_or_default(), limits)
                .map(|(h, _)| h);
            return match decoded {
                Ok(h) => Ok((h, n)),
                Err(e) => {
                    self.wipe(n);
                    let status = match e.disposition() {
                        Disposition::SessionError(st) => {
                            self.send_session_error(st, &session_error_for(st)).await;
                            st
                        }
                        Disposition::CloseSilently => RpcStatus::ProtocolViolation,
                    };
                    Err(SessionError::Protocol {
                        status,
                        rule: "a frame that does not decode",
                    })
                }
            };
        }
    }

    /// After `ECONNRESET`: Linux reports the reset to the side that still had frames unread by its peer, and it does
    /// so before the frames the peer sent first. Read on until EOF and feed each buffered frame to the machine, so a
    /// SESSION_ERROR storage sent before it closed is the reported cause (storage lane, #576).
    async fn drain_after_reset(&mut self) -> SessionError {
        for _ in 0..DRAIN_MAX_FRAMES {
            let got = tokio::time::timeout(DRAIN_WAIT, self.sock.recv()).await;
            let n = match got {
                Ok(Rx::Packet(p)) => {
                    self.buf = p;
                    self.buf.len()
                }
                Ok(Rx::Reset) => continue,
                _ => break,
            };
            let limits = self.session.decode_limits();
            let decoded = frame::decode_datagram(self.buf.get(..n).unwrap_or_default(), limits)
                .map(|(h, _)| h);
            if let Ok(h) = decoded {
                let now = self.now();
                let body = self.buf.get(HEADER_LEN..n).unwrap_or_default();
                let actions = self.session.on_frame(h, body, now);
                for a in actions {
                    if let Action::PeerError { status, error } = a {
                        self.wipe(n);
                        return SessionError::Peer {
                            status,
                            code: error.code,
                            wire_code: error.wire_code,
                        };
                    }
                }
            }
            self.wipe(n);
        }
        SessionError::Transport("connection reset by storage, no SESSION_ERROR buffered")
    }

    /// Feeds a received frame to the machine and executes its actions.
    async fn feed(&mut self, h: FrameHeader, n: usize) -> Result<(), SessionError> {
        let now = self.now();
        let body = self.buf.get(HEADER_LEN..n).unwrap_or_default();
        let actions = self.session.on_frame(h, body, now);
        let r = self.run_actions(actions).await;
        if r.is_err() {
            self.wipe(n);
        }
        r
    }
}

impl Drop for Conn {
    /// Closes cleanly: a frame of storage's still queued here when the lb closes would make the kernel report
    /// `ECONNRESET` to storage before the lb's last frame (a SESSION_ERROR or GOAWAY). So shut the write side (storage
    /// reads the last frame, then EOF) and close the channel: the reader then discards what storage still sends
    /// (bounded) until storage closes, and stops, dropping the socket. The frame buffer is wiped.
    fn drop(&mut self) {
        let _ = rustix::net::shutdown(self.sock.inner(), rustix::net::Shutdown::Write);
        self.sock.rx.close();
        self.buf.zeroize();
    }
}

/// A Ready session, kept by [`hold`].
pub(crate) struct Ready {
    conn: Conn,
    negotiated: Negotiated,
    /// SEAM-14 §3.15.1: this session's capability key (zeroized on drop), for P5-3d's capabilities.
    cap_key: SessionCapKey,
    /// SEAM-08 §3.6 rule 14: this session's permit key from storage (zeroized on drop), for P5-3d's permits.
    permit_key: Option<PermitKey>,
}

impl Ready {
    /// The negotiated parameters.
    pub(crate) fn negotiated(&self) -> Negotiated {
        self.negotiated
    }

    /// The session's `cap_key_id`.
    pub(crate) fn cap_key_id(&self) -> u32 {
        self.cap_key.key_id()
    }

    /// The permit key's generation, when storage sent one.
    pub(crate) fn permit_key_generation(&self) -> Option<u64> {
        self.permit_key.as_ref().map(|k| k.generation().get())
    }
}

/// Connects to storage's socket, retrying until `deadline`. The connect itself runs on a blocking thread: a listener
/// with a full backlog would otherwise block a runtime thread.
async fn connect_until(
    path: &std::path::Path,
    deadline: tokio::time::Instant,
) -> Result<Sock, SessionError> {
    loop {
        let p = path.to_path_buf();
        let attempt = tokio::time::timeout_at(
            deadline,
            tokio::task::spawn_blocking(move || seqpacket::connect(&p)),
        )
        .await;
        match attempt {
            Err(_) => return Err(SessionError::Connect),
            Ok(Ok(Ok(s))) => {
                // SEAM-08 INV-RPC-28: PRE_HELLO limits until Ready (§3.6 rule 8); a larger packet is refused
                return Sock::new(s, buffer_len(DecodeLimits::PRE_HELLO))
                    .map_err(|_| SessionError::Transport("the session's reader"));
            }
            Ok(Ok(Err(_))) | Ok(Err(_)) => {}
        }
        // storage not yet listening (or refusing): try again until the budget is spent
        if tokio::time::timeout_at(deadline, tokio::time::sleep(CONNECT_RETRY))
            .await
            .is_err()
        {
            return Err(SessionError::Connect);
        }
    }
}

/// The lb's own credentials as `SO_PEERCRED` reports them to storage (effective ids, the process id): its transport
/// binding is computed from them (SEAM-13 §3.14).
fn own_cred() -> Result<(u32, u32, u32), SessionError> {
    let pid = u32::try_from(rustix::process::getpid().as_raw_nonzero().get())
        .map_err(|_| SessionError::Local("own pid"))?;
    Ok((
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
        pid,
    ))
}

/// Establishes the session within the start budget (module documentation, steps 1-5).
///
/// # Errors
/// The first [`SessionError`].
pub(crate) async fn establish(
    me: &BedIdentity,
    inputs: &Inputs,
    p: &StartParams,
) -> Result<Ready, SessionError> {
    let deadline = tokio::time::Instant::now()
        .checked_add(p.budget)
        .ok_or(SessionError::Local("start budget"))?;
    let sock = connect_until(&inputs.path, deadline).await?;
    let cred = sock
        .inner()
        .peer_cred()
        .map_err(|_| SessionError::PeerCred("SO_PEERCRED unreadable"))?;
    // the uid is judged before a single byte is sent
    let peer_pid = check_peer(cred, p.uids)?;
    let mut conn = Conn::new(sock, Session::new(Side::Initiator, p.session, 0));
    conn.size_buffer();
    match tokio::time::timeout_at(deadline, handshake(&mut conn, me, inputs, cred, peer_pid)).await
    {
        Err(_) => Err(SessionError::Timeout),
        Ok(Err(e)) => Err(e),
        Ok(Ok((negotiated, cap_key, permit_key))) => {
            conn.size_buffer();
            Ok(Ready {
                conn,
                negotiated,
                cap_key,
                permit_key,
            })
        }
    }
}

/// The lb's HELLO body.
fn build_hello(
    me: &BedIdentity,
    inputs: &Inputs,
    ours: &LocalHello,
    nonce: [u8; hello::NONCE_LEN],
    instance_id: [u8; 16],
    share: &[u8],
) -> proto::Hello {
    let r = &me.admission_ref;
    let t = &inputs.topology;
    proto::Hello {
        protocol_major_min: u32::from(ours.versions.major_min),
        protocol_major_max: u32::from(ours.versions.major_max),
        protocol_minor: u32::from(ours.versions.minor),
        // interim, agreed with storage (#576; plan P5-3c-2 step 1): 32 zero bytes until SEAM-08's shared schema-bundle
        // digest exists. validate_hello checks only the length, and SEAM-08 §3.6 makes a mismatch an alarm, never a
        // refusal
        schema_bundle_digest: vec![0u8; hello::DIGEST_LEN],
        features_supported: Some(ours.offer.supported().into()),
        features_required: Some(ours.offer.required().into()),
        role: u32::from(ServiceRole::Lb.code()),
        // SEAM-11 OD-TOP-02: no instance registry yet; a random InstanceId at generation 1 per process start (bed)
        instance: Some(proto::InstanceRef {
            instance_id: instance_id.to_vec(),
            generation: BED_INSTANCE_GENERATION,
        }),
        // SEAM-11 OD-TOP-04: no cluster topology counter yet; generation 1 in the bed, as storage sends
        topology: Some(proto::Topology {
            site: t.site.clone(),
            rack: t.rack.clone(),
            server: t.server.clone(),
            topology_generation: 1,
        }),
        admission_result: me.admission_result.clone(),
        admission_ref: Some(proto::AdmissionRef {
            admission_id: r.admission.as_bytes().to_vec(),
            generation: r.generation.get(),
            service: Some(proto::ServiceInstanceRef {
                node_id: r.service.node.as_bytes().to_vec(),
                role: u32::from(ServiceRole::Lb.code()),
            }),
        }),
        authorized_namespaces_generation: 1,
        max_frame_body: ours.limits.max_frame_body,
        max_streams: ours.limits.max_streams,
        initial_event_credits: ours.limits.initial_event_credits,
        payload_transports: vec![1], // TransportKind::LocalIpc, SEAM-09 code 0x01
        nonce: nonce.to_vec(),
        // SEAM-08 INV-RPC-18: the initiator's proof travels in HELLO_FINISH, never in HELLO (0.9, §3.6 rule 15)
        channel_binding_proof: Vec::new(),
        trust_bundle_generation: BED_TRUST_BUNDLE_GENERATION,
        service_cert_chain: me
            .service_cert_chain
            .iter()
            .map(|c| c.as_ref().to_vec())
            .collect(),
        cap_key_share: share.to_vec(),
    }
}

/// HELLO → HELLO_ACK → HELLO_FINISH (module documentation, steps 3-5).
async fn handshake(
    conn: &mut Conn,
    me: &BedIdentity,
    inputs: &Inputs,
    cred: PeerCred,
    peer_pid: u32,
) -> Result<(Negotiated, SessionCapKey, Option<PermitKey>), SessionError> {
    let ours = local_hello().ok_or(SessionError::Local("the lb's feature offer"))?;
    let rng = SystemRandom::new();
    let mut nonce = [0u8; hello::NONCE_LEN];
    let mut instance_id = [0u8; 16];
    rng.fill(&mut nonce)
        .and_then(|()| rng.fill(&mut instance_id))
        .map_err(|_| SessionError::Local("system CSPRNG"))?;
    // InstanceId::from_bytes (SEAM-02) refuses all-zero; one fixed bit keeps the random id non-zero
    if let Some(b) = instance_id.first_mut() {
        *b |= 1;
    }
    let share = CapKeyShare::generate().map_err(|_| SessionError::Local("cap_key_share"))?;
    let our_share = share.public_share();

    // step 3: HELLO
    let body = build_hello(me, inputs, &ours, nonce, instance_id, &our_share).encode_to_vec();
    let len = u32::try_from(body.len()).map_err(|_| SessionError::Local("HELLO size"))?;
    let header = FrameHeader::new(FrameType::Hello, 0, 0, len, DecodeLimits::PRE_HELLO)
        .map_err(|_| SessionError::Local("HELLO size"))?;
    conn.send_frame(&header, &body).await?;

    // step 4: HELLO_ACK (or storage's SESSION_ERROR)
    let (h, n) = conn.recv_frame().await?;
    conn.feed(h, n).await?;
    // SEAM-08 INV-RPC-18: before Ready the machine takes only the HELLO_ACK (anything else closed above)
    if h.frame_type() != FrameType::HelloAck {
        conn.wipe(n);
        return Err(conn.refuse_hello(hello::HelloError::Undecodable).await);
    }
    let raw = hello::decode_hello_ack(conn.body(n));
    // SEAM-08 INV-RPC-19: the ack carries the permit key; the received copy is wiped at once
    conn.wipe(n);
    let raw = match raw {
        Ok(r) => r,
        Err(e) => return Err(conn.refuse_hello(e).await),
    };
    let ack = match hello::validate_hello_ack(raw, Transport::Uds, ServiceRole::Lb) {
        Ok(a) => a,
        Err(e) => return Err(conn.refuse_hello(e).await),
    };
    let now = bed_clock()?;
    let storage = match verify_storage(&ack, me, &inputs.anchors, now) {
        Ok(s) => s,
        Err(r) => return Err(conn.refuse_identity(r).await),
    };
    let shares_digest =
        match peer_binding::cap_key_shares_digest(&our_share, &ack.hello.cap_key_share) {
            Some(d) => d,
            None => {
                return Err(conn
                    .refuse_identity((
                        "storage's cap_key_share is over 65535 bytes",
                        registered(IdCode::KeyPossessionFailed),
                    ))
                    .await);
            }
        };
    let path = inputs.path.as_os_str().as_bytes();
    let storage_fields = TranscriptFields {
        transport: BindingTransport::UnixSeqpacket,
        initiator: Endpoint {
            node_id: *me.admission_ref.service.node.as_bytes(),
            role: ServiceRole::Lb.code(),
            instance_generation: BED_INSTANCE_GENERATION,
        },
        acceptor: storage.endpoint,
        initiator_nonce: nonce,
        acceptor_nonce: ack.hello.nonce,
        // SEAM-13 INV-ID-55: storage signed over its own credentials; the lb reads them from SO_PEERCRED of this socket
        // and the configured path, never from the message
        transport_binding: peer_binding::unix_transport_binding(path, cred.uid, cred.gid, peer_pid),
        cap_key_shares_digest: shares_digest,
    };
    // SEAM-13 INV-ID-55: the transcript is rebuilt with storage's side (Acceptor) and this session's trust-bundle
    // generation, never the message's, so a reflected proof never verifies
    if peer_binding::verify_proof(
        &storage.spki,
        &storage_fields,
        SignerSide::Acceptor,
        BED_TRUST_BUNDLE_GENERATION,
        &ack.hello.channel_binding_proof,
    )
    .is_err()
    {
        return Err(conn
            .refuse_identity((
                "storage's channel-binding proof does not verify",
                registered(IdCode::KeyPossessionFailed),
            ))
            .await);
    }
    tracing::info!(
        storage_admission_id = %hex(&storage.admission_id),
        storage_admission_generation = storage.admission_generation,
        storage_node_id = %hex(&storage.endpoint.node_id),
        not_after_ms = storage.not_after_ms,
        now_ms = now.0,
        clock = CLOCK_SOURCE,
        "storage's identity verified at HELLO_ACK (chain, decision, proof)"
    );
    let negotiated = match hello::negotiate_hello(&ours, &ack.hello) {
        Ok(n) => n,
        Err(e) => return Err(conn.refuse_hello(e).await),
    };
    // SEAM-14 OD-AUZ-04: the §3.15.1 Unix-domain key (default (a)), derived before HELLO_FINISH; a refused share is
    // never a Ready session
    let cap_key = match SessionCapKey::derive_uds(
        share,
        &ack.hello.cap_key_share,
        &nonce,
        &ack.hello.nonce,
        ack.cap_key_id.get(),
    ) {
        Ok(k) => k,
        Err(_) => {
            return Err(conn
                .refuse_identity((
                    "storage's cap_key_share is refused",
                    auz::AUZ_CAPABILITY_INVALID,
                ))
                .await);
        }
    };

    // step 5: HELLO_FINISH with the lb's own proof over its own credentials
    let (uid, gid, pid) = own_cred()?;
    let own_fields = TranscriptFields {
        transport_binding: peer_binding::unix_transport_binding(path, uid, gid, pid),
        ..storage_fields
    };
    let proof = peer_binding::sign_proof(
        &me.service_key,
        SERVICE_KEY_NAME,
        &own_fields,
        SignerSide::Initiator,
        BED_TRUST_BUNDLE_GENERATION,
    )
    .map_err(|_| SessionError::Local("the lb's own proof"))?;
    let finish = conn
        .session
        .send_finish(proof)
        .map_err(|_| SessionError::Local("HELLO_FINISH order"))?;
    conn.run_actions(vec![finish]).await?;
    // SEAM-08 INV-RPC-18: Ready only after HELLO_FINISH went out (0.9, §3.6 rule 15)
    let now = conn.now();
    conn.session
        .hello_verified(negotiated, now)
        .map_err(|_| SessionError::Local("hello order"))?;
    Ok((negotiated, cap_key, ack.permit_key))
}

/// Lower-case hex of an identifier, for a log field.
fn hex(b: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// How [`hold`] ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Held {
    /// `stop` resolved: a GOAWAY was sent and the session closed (exit 0).
    Stopped,
    /// The session was lost (exit 75; plan §0: never READY without a session).
    Lost(SessionError),
}

/// Keeps a Ready session (module documentation, step 6) until it is lost or `stop` resolves.
pub(crate) async fn hold(mut r: Ready, stop: impl Future<Output = ()>) -> Held {
    let mut stop = std::pin::pin!(stop);
    loop {
        tokio::select! {
            () = &mut stop => {
                let now = r.conn.now();
                if r.conn.session.phase() == Phase::Ready || r.conn.session.phase() == Phase::Draining {
                    let goaway = r.conn.session.start_drain(GoAwayReason::Drain, now);
                    let _ = r.conn.run_actions(goaway).await;
                }
                return Held::Stopped;
            }
            got = r.conn.recv_frame() => {
                let (h, n) = match got {
                    Ok(f) => f,
                    Err(e) => return Held::Lost(e),
                };
                let fed = r.conn.feed(h, n).await;
                r.conn.wipe(n);
                if let Err(e) = fed {
                    return Held::Lost(e);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
