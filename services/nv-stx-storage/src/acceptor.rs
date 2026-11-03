//! The bed's nvrpc/1 acceptor on `storage/rpc.sock` (D36 D9-1b; plan
//! `PLANS/implementation/notes/D36-D9-1b-storage-acceptor-plan.md` §1-§7; the operator's directive of 3 November 2026
//! 22:1x: the lb's READY needs one completed nvrpc/1 session to storage).
//!
//! Only in a `bed-file-identity` build. A production build has no service identity source yet, so it keeps D9-1a's
//! accept-and-close (fail closed). Per connection, in order (SEAM-08 §3.6 rules 8-15 through `machine::Session`, never
//! re-implemented; SEAM-13 0.23 §3.15a "Symmetric bed checks"):
//!
//! 1. `SO_PEERCRED`: the peer runs as storage's own uid, else close with no bytes ([`admit_peer`]); at most
//!    [`MAX_SESSIONS`] sessions, a further connection closed at once;
//! 2. HELLO within the 5 s handshake deadline (`SessionConfig::hello_timeout_ms`, enforced by `Session::poll`);
//! 3. the lb's chain to storage's `trust_bundle` (clientAuth), its decision bound to that leaf, role `Lb`, the
//!    `admission_ref` naming it, then `negotiate_hello` with storage's own offer;
//! 4. the session capability key is derived, then HELLO_ACK with storage's admission, permit key and proof;
//! 5. HELLO_FINISH: the lb's proof over `leaf_spki(lb leaf)` with the initiator's side and the lb's `SO_PEERCRED`
//!    transport binding, then `finish_verified` (Ready);
//! 6. serve: PING and liveness through the machine; a REQUEST is answered `METHOD_UNSUPPORTED` (no method is served
//!    before D9-1); on stop, GOAWAY then close.
//!
//! Every refusal after the uid check sends one SESSION_ERROR and closes. The receive buffer is zeroized after every
//! frame; the permit key and the capability key are zeroized on drop. Logs carry the reason class only.

use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::AsFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{CapKeyShare, SessionCapKey};
use nv_stx_errors::{NvStxError, auz, err, id, registry};
use nv_stx_identity::cert::{self, CertificateDer, KeyUsage, TrustAnchor, UnixTime};
use nv_stx_identity::decision::signers::{AdmissionSigners, decode_admission_signers};
use nv_stx_identity::decision::{DecisionKind, VerifyContext, verify_decision};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{Pkcs8KeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{
    self, DEFAULT_MAX_FRAME_BODY, DecodeLimits, Disposition, END_STREAM, FrameHeader, FrameType,
    HEADER_LEN,
};
use nv_stx_rpc::hello::{self, LocalHello, Transport, ValidHello};
use nv_stx_rpc::machine::{Action, GoAwayReason, Phase, Session, SessionConfig, session_error_for};
use nv_stx_rpc::permit::PermitKey;
use nv_stx_rpc::proto;
use nv_stx_rpc::session::{Limits, Offer, Side, Versions};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_transport::local_ipc::peer::PeerCred;
use nv_stx_transport::local_ipc::seqpacket::{SeqpacketError, SeqpacketListener, SeqpacketSocket};
use nv_stx_types::topology::ServiceRole;
use prost::Message;
use rustix::event::{PollFd, PollFlags, Timespec};
use zeroize::{Zeroize, Zeroizing};

use crate::config::{
    IdentityFiles, KeyFileFacts, OwnerRefusal, TopologyValues, check_key_facts, owner_rule,
    read_process_uids,
};

/// At most this many concurrent sessions (plan §3 step 1); a further connection is closed at once.
pub(crate) const MAX_SESSIONS: usize = 8;
/// The key name of storage's file-backed service key in its one-key store.
const KEY_NAME: &str = "storage-service";
/// SEAM-13 §3.15a: until a `TrustBundle` exists both sides send and sign with trust-bundle generation 1.
const BED_TRUST_BUNDLE_GENERATION: u64 = 1;
/// The audience a service decision on the nvrpc/1 plane lists (SEAM-13 §3.15a).
const PEER_AUDIENCE: &str = "peers";
/// How long a blocked wait sleeps before it re-checks the stop flag and the session timer.
const POLL_SLICE_MS: i64 = 200;
/// A send to a peer that does not read never blocks a session thread for longer than this.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);
/// SEAM-08 §3.25 `rpc.max_streams_per_session` default.
const MAX_STREAMS: u32 = 1_024;
/// Control-event credits granted per stream (no SEAM-08 tunable names it yet; no stream carries events before D9-1).
const INITIAL_EVENT_CREDITS: u32 = 16;
/// The size caps of the identity files read at start (the PEM files hold DER at most `hello::MAX_CERT_CHAIN`).
const MAX_PEM_FILE: u64 = 64 * 1024;

/// Storage's role code (SEAM-02).
const STORAGE_ROLE: u16 = ServiceRole::Storage.code();
/// The lb's role code (SEAM-02).
const LB_ROLE: u16 = ServiceRole::Lb.code();

/// Why the bed identity was refused at start: exit 78, never READY.
#[derive(Debug)]
pub(crate) struct IdentityRefused(pub(crate) String);

impl core::fmt::Display for IdentityRefused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

fn refused(what: &str, why: impl core::fmt::Display) -> IdentityRefused {
    IdentityRefused(format!("{what}: {why}"))
}

/// The bed's system clock (SEAM-13 0.23 §3.15a "Bed-only exception, the system clock"): Unix milliseconds and
/// webpki's time. Only in a `bed-file-identity` build (this module exists only there); a production build uses SEAM-06
/// `TrustedTime` with no fallback.
#[allow(
    clippy::disallowed_methods,
    reason = "SEAM-13 §3.15a: the bed-only system clock; production uses TrustedTime"
)]
fn bed_system_clock() -> (u64, UnixTime) {
    // SEAM-13 INV-ID-57: the system clock is read only in a bed-file-identity build (§3.15a)
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        UnixTime::since_unix_epoch(d),
    )
}

/// This process's `(euid, overflow uid)` view (the config's [`read_process_uids`]); unreadable refuses the start.
fn uids() -> Result<(u32, u32), IdentityRefused> {
    read_process_uids()
        .ok_or_else(|| refused("uid view", "/proc/self/status or overflowuid unreadable"))
}

/// Reads an identity file with no symlink followed, bounded by `cap` bytes. The open never blocks (`O_NONBLOCK`: a FIFO
/// at the path would otherwise block the start until a writer appears), and anything but a regular file is refused on
/// the opened descriptor before a byte is read. A private file must also pass `check_key_facts` (regular, 0600 or
/// tighter, owned by storage's mapped uid) on that descriptor.
fn read_identity_file(
    path: &Path,
    cap: u64,
    private: bool,
    key: &'static str,
) -> Result<Zeroizing<Vec<u8>>, IdentityRefused> {
    use std::io::Read;
    use std::os::unix::fs::MetadataExt;
    // O_NONBLOCK: opening a FIFO for reading returns at once; it has no effect on a regular file's reads
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::CLOEXEC
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(|e| refused(key, e))?;
    let file = std::fs::File::from(fd);
    // fstat on the descriptor actually opened, before any read: a FIFO, device, socket or directory is refused
    let md = file.metadata().map_err(|e| refused(key, e))?;
    if !md.file_type().is_file() {
        return Err(refused(key, "not a regular file"));
    }
    if private {
        let (me, overflow) = uids()?;
        let facts = KeyFileFacts {
            regular: md.file_type().is_file(),
            mode: md.mode(),
            owner: md.uid(),
        };
        // SEAM-13 INV-ID-56: the same owner rule as the configuration check, on the descriptor actually read
        check_key_facts(facts, me, overflow, key).map_err(|e| refused(key, e))?;
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|e| refused(key, e))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > cap {
        return Err(refused(key, format!("larger than {cap} bytes")));
    }
    Ok(bytes)
}

/// Storage's verified bed identity, loaded once before READY (plan §2).
pub(crate) struct BedIdentity {
    chain: Vec<Vec<u8>>,
    anchors: Vec<TrustAnchor<'static>>,
    keystore: Pkcs8KeyStore,
    signers: AdmissionSigners,
    admission_result: Vec<u8>,
    admission_id: [u8; 16],
    admission_generation: u64,
    node_id: [u8; 16],
}

impl core::fmt::Debug for BedIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: no key material; the admission names only
        f.debug_struct("BedIdentity")
            .field("certificates", &self.chain.len())
            .field("anchors", &self.anchors.len())
            .field("admission_generation", &self.admission_generation)
            .finish_non_exhaustive()
    }
}

impl BedIdentity {
    /// Loads and checks storage's own bed identity (SEAM-13 0.23 §3.15a load-time check, refusal-only): the signers
    /// file decodes; the trust bundle gives anchors; the key's SPKI is the leaf's (A4); storage's own decision verifies
    /// bound to its own leaf with role `Storage`; the `admission_ref` is derived from it, never configured.
    pub(crate) fn load(files: &IdentityFiles) -> Result<Self, IdentityRefused> {
        let signers_bytes = read_identity_file(
            &files.admission_signers,
            u64::try_from(nv_stx_identity::decision::signers::SIGNERS_FILE_CAP).unwrap_or(u64::MAX),
            true,
            "identity.files.admission_signers",
        )?;
        // SEAM-13 INV-ID-56: the unsigned signers file is decoded only in this bed build, and only for a dev-* domain
        let signers = decode_admission_signers(&signers_bytes)
            .map_err(|e| refused("identity.files.admission_signers", e))?;
        let chain_pem = read_identity_file(
            &files.service_cert_chain,
            MAX_PEM_FILE,
            false,
            "identity.files.service_cert_chain",
        )?;
        let chain: Vec<Vec<u8>> = cert::pem_certificates(&chain_pem)
            .map_err(|e| refused("identity.files.service_cert_chain", e))?
            .into_iter()
            .map(|c| c.as_ref().to_vec())
            .collect();
        if chain.iter().map(Vec::len).sum::<usize>() > hello::MAX_CERT_CHAIN {
            return Err(refused(
                "identity.files.service_cert_chain",
                "over the 8 KiB HELLO bound",
            ));
        }
        let leaf = chain
            .first()
            .ok_or_else(|| refused("identity.files.service_cert_chain", "no certificate"))?;
        let bundle = read_identity_file(
            &files.trust_bundle,
            MAX_PEM_FILE,
            false,
            "identity.files.trust_bundle",
        )?;
        let anchors =
            cert::trust_anchors(&bundle).map_err(|e| refused("identity.files.trust_bundle", e))?;
        let key_pem = read_identity_file(
            &files.service_key,
            MAX_PEM_FILE,
            true,
            "identity.files.service_key",
        )?;
        let keystore = Pkcs8KeyStore::from_pem(KEY_NAME, &key_pem)
            .map_err(|e| refused("identity.files.service_key", e))?;
        drop(key_pem);
        let leaf_spki = peer_binding::leaf_spki(leaf)
            .ok_or_else(|| refused("identity.files.service_cert_chain", "leaf does not parse"))?;
        let key_spki = keystore
            .public_key_spki(KEY_NAME)
            .map_err(|e| refused("identity.files.service_key", e))?;
        // SEAM-13 INV-ID-57: A4, the proof key and the decision bind the same key (§3.15a)
        if key_spki != leaf_spki {
            return Err(refused(
                "identity.files.service_key",
                "its public key is not the service certificate's",
            ));
        }
        let admission_result = read_identity_file(
            &files.admission_result,
            u64::try_from(hello::MAX_ADMISSION_RESULT).unwrap_or(u64::MAX),
            true,
            "identity.files.admission_result",
        )?
        .to_vec();
        let (now_ms, _) = bed_system_clock();
        let keys = signers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let ctx = VerifyContext {
            trust_domain: signers.trust_domain(),
            cluster_id: *signers.cluster_id(),
            audience: PEER_AUDIENCE,
            expected_kind: DecisionKind::Service,
            now_ms,
            member_keys: &keys,
            require_production: false,
            // SEAM-13 INV-ID-56: a bed has no revocation feed (§3.15a)
            is_revoked: &never,
            presented_spki_sha256: peer_binding::leaf_spki_sha256(leaf),
        };
        // SEAM-13 INV-ID-57: storage's own decision, bound to its own leaf; refusal-only, nothing cached as valid
        let v = verify_decision(&admission_result, &ctx)
            .map_err(|e| refused("identity.files.admission_result", e))?;
        let role = v.decision.service.as_ref().map(|s| s.role);
        if role != Some(u64::from(STORAGE_ROLE)) {
            return Err(refused(
                "identity.files.admission_result",
                "not a Storage decision",
            ));
        }
        let c = &v.decision.common;
        let (admission_id, admission_generation, node_id) =
            (c.admission_id, c.generation, c.node_id);
        drop(keys);
        tracing::info!(
            generation = admission_generation,
            clock = "system-bed",
            "storage admission decision verified at load (refusal-only precheck)"
        );
        Ok(Self {
            chain,
            anchors,
            keystore,
            signers,
            admission_result,
            admission_id,
            admission_generation,
            node_id,
        })
    }

    fn admission_ref(&self) -> proto::AdmissionRef {
        proto::AdmissionRef {
            admission_id: self.admission_id.to_vec(),
            generation: self.admission_generation,
            service: Some(proto::ServiceInstanceRef {
                node_id: self.node_id.to_vec(),
                role: u32::from(STORAGE_ROLE),
            }),
        }
    }
}

/// Why a peer was closed before any byte (plan §3 step 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerRefusal {
    /// Storage's own uid is the overflow uid (an unmapped user namespace): an unmapped peer would read as the same
    /// uid, so no peer can be told apart from storage.
    Unmapped,
    /// The peer runs as another uid.
    OtherUid,
    /// The peer's pid does not convert to `u32`.
    BadPid,
}

/// The bed's `SO_PEERCRED` rule: the peer must run as storage's own, mapped uid (`own_uid` ≠ `overflow`); returns its
/// pid as `u32`.
pub(crate) fn admit_peer(own_uid: u32, overflow: u32, peer: PeerCred) -> Result<u32, PeerRefusal> {
    // SEAM-09 OD-TR-05: bed-only deviation (XO D-R3): the bed runs lb and storage as one uid, not distinct service uids
    match owner_rule(peer.uid, own_uid, overflow) {
        Ok(()) => {}
        Err(OwnerRefusal::Unmapped) => return Err(PeerRefusal::Unmapped),
        Err(OwnerRefusal::Foreign) => return Err(PeerRefusal::OtherUid),
    }
    u32::try_from(peer.pid).map_err(|_| PeerRefusal::BadPid)
}

/// What every session of this process shares.
pub(crate) struct ProcessCtx {
    ident: BedIdentity,
    socket_path: Vec<u8>,
    uid: u32,
    overflow: u32,
    gid: u32,
    pid: u32,
    instance_id: [u8; 16],
    topology: TopologyValues,
    epoch: AtomicU64,
    /// The sessions holding a [`SessionSlot`].
    active: Arc<AtomicUsize>,
}

/// One of the [`MAX_SESSIONS`] session slots. It is released on drop, so a session thread that unwinds from a panic,
/// or a thread that never starts, still gives its slot back.
struct SessionSlot(Arc<AtomicUsize>);

impl SessionSlot {
    /// Takes a slot, or `None` when all [`MAX_SESSIONS`] are held (the count is left unchanged).
    fn claim(active: &Arc<AtomicUsize>) -> Option<Self> {
        if active.fetch_add(1, Ordering::AcqRel) >= MAX_SESSIONS {
            active.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self(Arc::clone(active)))
    }
}

impl Drop for SessionSlot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

impl ProcessCtx {
    /// The context of the acceptor on `socket_path` (the exact bound path the lb dials).
    pub(crate) fn new(
        ident: BedIdentity,
        socket_path: &Path,
        topology: TopologyValues,
    ) -> Result<Self, IdentityRefused> {
        let mut instance_id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut instance_id)
            .map_err(|_| refused("instance id", "system CSPRNG failed"))?;
        // InstanceId::from_bytes (SEAM-02) refuses all-zero; one fixed bit keeps the random id non-zero
        instance_id[0] |= 1;
        let pid = u32::try_from(rustix::process::getpid().as_raw_nonzero().get())
            .map_err(|_| refused("pid", "out of range"))?;
        let (uid, overflow) = uids()?;
        Ok(Self {
            ident,
            socket_path: socket_path.as_os_str().as_bytes().to_vec(),
            // SO_PEERCRED reports these to the lb: the effective ids and the pid at listen()
            uid,
            overflow,
            gid: rustix::process::getegid().as_raw(),
            pid,
            instance_id,
            topology,
            epoch: AtomicU64::new(1),
            active: Arc::new(AtomicUsize::new(0)),
        })
    }
}

/// The accept thread and its sessions.
pub(crate) struct Acceptor {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Acceptor {
    /// Starts accepting on `listener` (non-blocking, so the thread can watch `stop`).
    pub(crate) fn spawn(
        listener: Arc<SeqpacketListener>,
        ctx: Arc<ProcessCtx>,
    ) -> Result<Self, std::io::Error> {
        rustix::io::ioctl_fionbio(listener.as_fd(), true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("storage-rpc-accept".into())
            .spawn(move || accept_loop(&listener, &ctx, &flag))?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Acceptor {
    fn drop(&mut self) {
        // every session sees the flag within one poll slice, sends GOAWAY if Ready, and closes
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn poll_in(fd: impl AsFd, ms: i64) -> Result<bool, rustix::io::Errno> {
    let t = Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    let mut fds = [PollFd::new(&fd, PollFlags::IN)];
    match rustix::event::poll(&mut fds, Some(&t)) {
        Ok(0) => Ok(false),
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::INTR) => Ok(false),
        Err(e) => Err(e),
    }
}

fn accept_loop(listener: &SeqpacketListener, ctx: &Arc<ProcessCtx>, stop: &Arc<AtomicBool>) {
    let mut sessions: Vec<std::thread::JoinHandle<()>> = Vec::new();
    while !stop.load(Ordering::Relaxed) {
        sessions.retain(|h| !h.is_finished());
        match poll_in(listener.as_fd(), POLL_SLICE_MS) {
            Ok(false) => continue,
            Ok(true) => {}
            Err(e) => {
                tracing::warn!(error = %e, "rpc.sock poll failed");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        }
        let sock = match listener.accept() {
            Ok(s) => s,
            Err(SeqpacketError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => {
                // back off rather than spin on a persistent accept error (EMFILE)
                tracing::warn!(error = %e, "rpc.sock accept failed");
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        // SEAM-08 INV-RPC-16: bounded: at most MAX_SESSIONS sessions; a further connection is closed at once
        let Some(slot) = SessionSlot::claim(&ctx.active) else {
            drop(sock);
            tracing::warn!(
                limit = MAX_SESSIONS,
                "nvrpc/1 connection closed: session limit"
            );
            continue;
        };
        let (c, s) = (Arc::clone(ctx), Arc::clone(stop));
        match std::thread::Builder::new()
            .name("storage-rpc-session".into())
            .spawn(move || {
                // the slot is released when this closure ends, returns or unwinds
                let _slot = slot;
                serve_connection(sock, &c, &s);
            }) {
            Ok(h) => sessions.push(h),
            // a thread that was not started dropped its closure, and the slot with it
            Err(e) => tracing::warn!(error = %e, "nvrpc/1 session thread not started"),
        }
    }
    for h in sessions {
        let _ = h.join();
    }
}

/// Storage's own HELLO offer, fixed in code and never derived from the lb's (plan §3 step 4; nv-stx8's agreement:
/// `CORE_V1` required; `TRANSPORT_LOCAL_OWNED` and `PERMIT_SHA256` supported; no `META_POLICY_STATE` until storage
/// serves method 8).
fn local_hello() -> Option<LocalHello> {
    let supported = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256);
    let required = FeatureSet::EMPTY.with(Feature::CORE_V1);
    Some(LocalHello {
        role: ServiceRole::Storage,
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

/// A refusal: the `RpcStatus` and the SEAM-20 error of the SESSION_ERROR.
type Refusal = (RpcStatus, NvStxError);

fn id_refusal(code: IdCode) -> Refusal {
    // SEAM-20 INV-ERR-02: the SEAM-13 code as registered (schemas/errors/id.v1.toml), never a literal
    let c = registry::lookup_name(code.as_str())
        .map(registry::CodeEntry::code)
        .unwrap_or(err::ERR_INTERNAL);
    (RpcStatus::Failed, NvStxError::builder(c).build())
}

fn internal() -> Refusal {
    (
        RpcStatus::Internal,
        NvStxError::builder(err::ERR_INTERNAL).build(),
    )
}

fn hello_refusal(e: hello::HelloError) -> Refusal {
    let st = e.status();
    (st, session_error_for(st))
}

/// The lb, as verified at HELLO (SEAM-13 0.23 §3.15a checks 1-4).
struct VerifiedLb {
    /// The DER SPKI of its leaf, for the HELLO_FINISH proof.
    spki: Vec<u8>,
    /// Its transcript endpoint: node and role from the verified decision, instance generation from the HELLO.
    endpoint: Endpoint,
}

/// SEAM-13 0.23 §3.15a "Symmetric bed checks" 1-4 on the lb's HELLO, first failure wins.
fn verify_lb(vh: &ValidHello, ident: &BedIdentity) -> Result<VerifiedLb, Refusal> {
    let (now_ms, now) = bed_system_clock();
    let chain: Vec<CertificateDer<'_>> = vh
        .service_cert_chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // SEAM-13 INV-ID-57: check 1, the lb's chain to storage's own trust bundle, clientAuth (the initiator's usage)
    let leaf = cert::verify_chain_to_bundle(&chain, &ident.anchors, now, KeyUsage::client_auth())
        .map_err(id_refusal)?;
    let spki = peer_binding::leaf_spki(leaf.as_ref())
        .ok_or_else(|| id_refusal(IdCode::CertChainInvalid))?;
    let keys = ident.signers.member_keys();
    let never = |_: &[u8; 16], _: u64| false;
    let ctx = VerifyContext {
        trust_domain: ident.signers.trust_domain(),
        cluster_id: *ident.signers.cluster_id(),
        audience: PEER_AUDIENCE,
        expected_kind: DecisionKind::Service,
        now_ms,
        member_keys: &keys,
        require_production: false,
        // SEAM-13 INV-ID-56: a bed has no revocation feed (§3.15a)
        is_revoked: &never,
        presented_spki_sha256: peer_binding::leaf_spki_sha256(leaf.as_ref()),
    };
    // SEAM-13 INV-ID-57: check 2, the lb's decision, bound to the leaf it presented (KeyHashMismatch otherwise)
    let v = verify_decision(&vh.admission_result, &ctx).map_err(|e| id_refusal(e.code()))?;
    let svc = v
        .decision
        .service
        .as_ref()
        .ok_or_else(|| id_refusal(IdCode::AdmissionMissing))?;
    // SEAM-13 INV-ID-57: check 3, the decision's role (key 31) is the HELLO role, and storage accepts only Lb, so a
    // Storage key never obtains the lb's permit key
    if vh.role != ServiceRole::Lb || svc.role != u64::from(LB_ROLE) {
        // nv-stx-identity's IdCode has no ID_ROLE_MISMATCH variant yet; the registered SEAM-13 code is used directly
        return Err((
            RpcStatus::Failed,
            NvStxError::builder(id::ID_ROLE_MISMATCH).build(),
        ));
    }
    let c = &v.decision.common;
    let r = &vh.admission_ref;
    // SEAM-13 INV-ID-57: check 4, the HELLO admission_ref names that decision
    if r.admission.as_bytes() != &c.admission_id
        || r.generation.get() != c.generation
        || r.service.node.as_bytes() != &c.node_id
    {
        return Err(id_refusal(IdCode::AdmissionMissing));
    }
    tracing::info!(
        generation = c.generation,
        clock = "system-bed",
        "lb admission decision verified"
    );
    Ok(VerifiedLb {
        spki,
        // SEAM-13 INV-ID-57: the initiator endpoint comes from the verified decision, never the unverified HELLO
        endpoint: Endpoint {
            node_id: c.node_id,
            role: LB_ROLE,
            instance_generation: vh.instance.generation.get(),
        },
    })
}

/// What a wait on the socket returned.
enum Recv {
    /// One frame: its header and the datagram length in the buffer.
    Frame(FrameHeader, usize),
    /// The stop flag is set (only reported in Ready).
    Stop,
    /// The session ended (the peer closed, a refusal or timeout was sent, or a send failed).
    Closed,
}

/// One connection's session state.
struct Conn {
    sock: SeqpacketSocket,
    session: Session,
    started: Instant,
    buf: Zeroizing<Vec<u8>>,
}

impl Conn {
    fn now(&self) -> u64 {
        u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// The receive buffer for the session's current limits: one byte over a full frame (`decode_datagram`'s
    /// contract; the helper also refuses a truncated packet).
    fn size_buffer(&mut self) {
        let want = HEADER_LEN
            .saturating_add(usize::try_from(self.session.decode_limits().body_bound()).unwrap_or(0))
            .saturating_add(1);
        if self.buf.len() != want {
            self.buf.zeroize();
            *self.buf = vec![0u8; want];
        }
    }

    fn send_frame(&self, header: &FrameHeader, body: &[u8]) -> bool {
        let mut packet = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(body.len())));
        packet.extend_from_slice(&header.encode());
        packet.extend_from_slice(body);
        self.sock.send(&packet).is_ok()
    }

    /// Sends a SESSION_ERROR without the operator fields (the peer is not admitted, SEAM-20 INV-ERR-05).
    fn send_session_error(&self, status: RpcStatus, error: &NvStxError) {
        let mut wire = error.to_status();
        // SEAM-20 INV-ERR-05: operator detail never reaches a lower-trust audience; an unadmitted peer is one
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
            let _ = self.send_frame(&h, &body);
        }
    }

    /// Ends the session with a SESSION_ERROR (plan §3 step 3 "Refusals"). Logs the reason class only.
    fn refuse(&mut self, (status, error): Refusal, class: &'static str) -> Recv {
        tracing::warn!(
            reason = class,
            status = status.name(),
            code = %error.code(),
            "nvrpc/1 session refused"
        );
        self.send_session_error(status, &error);
        Recv::Closed
    }

    /// Executes the machine's actions; `true` when the session ended.
    fn exec(&mut self, actions: Vec<Action>) -> bool {
        let mut closed = false;
        for a in actions {
            match a {
                Action::Send { header, body } => {
                    if !self.send_frame(&header, &body) {
                        closed = true;
                    }
                }
                Action::Close { status } => {
                    if status != RpcStatus::Ok {
                        tracing::warn!(status = status.name(), "nvrpc/1 session closed");
                        self.send_session_error(status, &session_error_for(status));
                    }
                    closed = true;
                }
                Action::PeerError { status, .. } => {
                    tracing::warn!(
                        status = status.map(RpcStatus::name),
                        "nvrpc/1 peer ended the session"
                    );
                    closed = true;
                }
                // no stream of ours exists and no work runs before D9-1, so nothing is reselected or reconciled
                Action::Unprocessed(_) | Action::Abandoned(_) => {}
            }
            if closed {
                break;
            }
        }
        closed || self.session.phase() == Phase::Closed
    }

    /// Waits for one frame, running the session timer (hello deadline, liveness) every slice. In Ready, a set stop
    /// flag is reported; before Ready it closes the session with no frame (plan §3 step 8).
    fn recv(&mut self, stop: &AtomicBool) -> Recv {
        loop {
            if stop.load(Ordering::Relaxed) {
                return if self.session.phase() == Phase::Ready {
                    Recv::Stop
                } else {
                    Recv::Closed
                };
            }
            let now = self.now();
            let timer = self.session.poll(now);
            if self.exec(timer) {
                return Recv::Closed;
            }
            match poll_in(self.sock.as_fd(), POLL_SLICE_MS) {
                Ok(false) => continue,
                Ok(true) => {}
                Err(_) => return Recv::Closed,
            }
            let n = match self.sock.recv(&mut self.buf) {
                Ok(n) => n,
                Err(SeqpacketError::Truncated { .. }) => {
                    // a frame over the agreed bound (SEAM-08 INV-RPC-28)
                    self.send_session_error(
                        RpcStatus::ProtocolViolation,
                        &session_error_for(RpcStatus::ProtocolViolation),
                    );
                    return Recv::Closed;
                }
                Err(SeqpacketError::Io(e))
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => return Recv::Closed,
            };
            let limits = self.session.decode_limits();
            let decoded = frame::decode_datagram(self.buf.get(..n).unwrap_or_default(), limits)
                .map(|(h, _)| h);
            match decoded {
                Ok(h) => return Recv::Frame(h, n),
                Err(e) => {
                    self.wipe(n);
                    if let Disposition::SessionError(st) = e.disposition() {
                        self.send_session_error(st, &session_error_for(st));
                    }
                    return Recv::Closed;
                }
            }
        }
    }

    /// The body of the frame at the front of the buffer.
    fn body(&self, n: usize) -> &[u8] {
        self.buf.get(HEADER_LEN..n).unwrap_or_default()
    }

    /// Feeds the received frame to the machine; `true` when the session ended.
    fn feed(&mut self, h: FrameHeader, n: usize) -> bool {
        let now = self.now();
        let body = self.buf.get(HEADER_LEN..n).unwrap_or_default();
        let actions = self.session.on_frame(h, body, now);
        self.exec(actions)
    }

    /// Zeroizes the first `n` bytes of the receive buffer (plan §3 step 7).
    fn wipe(&mut self, n: usize) {
        if let Some(b) = self.buf.get_mut(..n) {
            b.zeroize();
        }
    }
}

impl Drop for Conn {
    /// Closes cleanly. A peer frame still queued on our side when we close makes the kernel report `ECONNRESET` to the
    /// peer before its queued data, which would lose the SESSION_ERROR or GOAWAY just sent (an lb may pipeline a
    /// REQUEST behind HELLO_FINISH, SEAM-08 rule 15). So: shut our write side (the peer reads our last frame, then
    /// EOF), discard what is queued (bounded, non-blocking), and wipe the buffer.
    fn drop(&mut self) {
        let _ = rustix::net::shutdown(&self.sock, rustix::net::Shutdown::Write);
        for _ in 0..64 {
            match rustix::net::recv(
                &self.sock,
                &mut self.buf[..],
                rustix::net::RecvFlags::DONTWAIT | rustix::net::RecvFlags::TRUNC,
            ) {
                Ok((_, full)) if full > 0 => {}
                _ => break,
            }
        }
        self.buf.zeroize();
    }
}

/// The session keys of a Ready session, kept for D9-1 (Dispatch admission) and D9-3 (permits). Both zeroize on drop.
struct ReadyKeys {
    _cap_key: SessionCapKey,
    _permit_key: PermitKey,
}

fn serve_connection(sock: SeqpacketSocket, ctx: &ProcessCtx, stop: &AtomicBool) {
    let Ok(cred) = sock.peer_cred() else {
        return;
    };
    // SEAM-09 OD-TR-05: bed-only same-uid rule; any other peer is closed with no bytes
    let lb_pid = match admit_peer(ctx.uid, ctx.overflow, cred) {
        Ok(p) => p,
        Err(r) => {
            tracing::warn!(reason = ?r, "nvrpc/1 connection closed: peer refused");
            return;
        }
    };
    if rustix::net::sockopt::set_socket_timeout(
        &sock,
        rustix::net::sockopt::Timeout::Send,
        Some(SEND_TIMEOUT),
    )
    .is_err()
    {
        return;
    }
    let mut conn = Conn {
        sock,
        session: Session::new(Side::Acceptor, SessionConfig::default(), 0),
        started: Instant::now(),
        buf: Zeroizing::new(Vec::new()),
    };
    conn.size_buffer();
    let Some(keys) = handshake(&mut conn, ctx, cred, lb_pid, stop) else {
        return;
    };
    tracing::info!("nvrpc/1 session ready");
    serve(&mut conn, stop);
    drop(keys);
}

/// HELLO → HELLO_ACK → HELLO_FINISH (plan §3 steps 2-6). `None` after any refusal (already sent).
fn handshake(
    conn: &mut Conn,
    ctx: &ProcessCtx,
    cred: PeerCred,
    lb_pid: u32,
    stop: &AtomicBool,
) -> Option<ReadyKeys> {
    let ident = &ctx.ident;
    // step 2: HELLO
    let Recv::Frame(h, n) = conn.recv(stop) else {
        return None;
    };
    if conn.feed(h, n) {
        conn.wipe(n);
        return None;
    }
    // SEAM-08 INV-RPC-18: the machine took only a HELLO here; anything else closed above
    if h.frame_type() != FrameType::Hello {
        conn.wipe(n);
        conn.refuse(hello_refusal(hello::HelloError::Undecodable), "not a HELLO");
        return None;
    }
    let decoded = proto::Hello::decode(conn.body(n));
    conn.wipe(n);
    let Ok(raw) = decoded else {
        conn.refuse(
            hello_refusal(hello::HelloError::Undecodable),
            "HELLO undecodable",
        );
        return None;
    };
    let vh = match hello::validate_hello(raw, Transport::Uds, Side::Initiator) {
        Ok(v) => v,
        Err(e) => {
            conn.refuse(hello_refusal(e), "HELLO invalid");
            return None;
        }
    };
    // step 3: the lb's identity (SEAM-13 §3.15a checks 1-4)
    let lb = match verify_lb(&vh, ident) {
        Ok(v) => v,
        Err(r) => {
            conn.refuse(r, "lb identity");
            return None;
        }
    };
    let Some(ours) = local_hello() else {
        conn.refuse(internal(), "local offer");
        return None;
    };
    let negotiated = match hello::negotiate_hello(&ours, &vh) {
        Ok(n) => n,
        Err(e) => {
            conn.refuse(hello_refusal(e), "negotiation");
            return None;
        }
    };
    // step 4: HELLO_ACK, the capability key derived first (plan §3 step 6)
    let rng = SystemRandom::new();
    let mut nonce = [0u8; hello::NONCE_LEN];
    let mut id = [0u8; 4];
    if rng.fill(&mut nonce).is_err() || rng.fill(&mut id).is_err() {
        conn.refuse(internal(), "random");
        return None;
    }
    // a fresh, non-zero cap_key_id per session (SEAM-08 §3.6)
    let cap_key_id = NonZeroU32::new(u32::from_be_bytes(id)).unwrap_or(NonZeroU32::MIN);
    let Ok(share) = CapKeyShare::generate() else {
        conn.refuse(internal(), "key share");
        return None;
    };
    let our_share = share.public_share();
    let Some(shares_digest) = peer_binding::cap_key_shares_digest(&vh.cap_key_share, &our_share)
    else {
        conn.refuse(id_refusal(IdCode::KeyPossessionFailed), "key share");
        return None;
    };
    let acceptor = Endpoint {
        node_id: ident.node_id,
        role: STORAGE_ROLE,
        instance_generation: 1,
    };
    let ours_fields = TranscriptFields {
        transport: BindingTransport::UnixSeqpacket,
        initiator: lb.endpoint,
        acceptor,
        initiator_nonce: vh.nonce,
        acceptor_nonce: nonce,
        // SEAM-13 INV-ID-55: our own SO_PEERCRED values over the exact bound socket path (§3.14)
        transport_binding: peer_binding::unix_transport_binding(
            &ctx.socket_path,
            ctx.uid,
            ctx.gid,
            ctx.pid,
        ),
        cap_key_shares_digest: shares_digest,
    };
    let Ok(proof) = peer_binding::sign_proof(
        &ident.keystore,
        KEY_NAME,
        &ours_fields,
        SignerSide::Acceptor,
        BED_TRUST_BUNDLE_GENERATION,
    ) else {
        conn.refuse(internal(), "own proof");
        return None;
    };
    // SEAM-14 INV-AUZ-42: the key is derived before the ack is sent; a refused lb share is never a Ready session
    let cap_key = match SessionCapKey::derive_uds(
        share,
        &vh.cap_key_share,
        &vh.nonce,
        &nonce,
        cap_key_id.get(),
    ) {
        Ok(k) => k,
        Err(_) => {
            conn.refuse(
                (
                    RpcStatus::Failed,
                    NvStxError::builder(auz::AUZ_CAPABILITY_INVALID).build(),
                ),
                "lb key share",
            );
            return None;
        }
    };
    let epoch =
        NonZeroU64::new(ctx.epoch.fetch_add(1, Ordering::Relaxed)).unwrap_or(NonZeroU64::MIN);
    let Ok(permit_key) = PermitKey::generate(epoch) else {
        conn.refuse(internal(), "permit key");
        return None;
    };
    let t = &ctx.topology;
    let mut ack = proto::HelloAck {
        hello: Some(proto::Hello {
            protocol_major_min: u32::from(ours.versions.major_min),
            protocol_major_max: u32::from(ours.versions.major_max),
            protocol_minor: u32::from(ours.versions.minor),
            // the interim digest agreed with nv-stx8 (plan §7): validate_hello checks only its length, and SEAM-08
            // makes a mismatch an alarm, never a refusal; nv_stx_rpc::hello::schema_bundle_digest() replaces it
            schema_bundle_digest: vec![0u8; hello::DIGEST_LEN],
            features_supported: Some(ours.offer.supported().into()),
            features_required: Some(ours.offer.required().into()),
            role: u32::from(STORAGE_ROLE),
            // SEAM-11 OD-TOP-02: no instance registry yet; a random 16-byte InstanceId at generation 1 per process (bed)
            instance: Some(proto::InstanceRef {
                instance_id: ctx.instance_id.to_vec(),
                generation: 1,
            }),
            // SEAM-11 OD-TOP-04: no cluster topology counter yet; generation 1 in the bed, as the lb sends
            topology: Some(proto::Topology {
                site: t.site.clone(),
                rack: t.rack.clone(),
                server: t.server.clone(),
                topology_generation: 1,
            }),
            admission_result: ident.admission_result.clone(),
            admission_ref: Some(ident.admission_ref()),
            authorized_namespaces_generation: 1,
            max_frame_body: ours.limits.max_frame_body,
            max_streams: ours.limits.max_streams,
            initial_event_credits: ours.limits.initial_event_credits,
            payload_transports: vec![1], // TransportKind::LocalIpc (0x01, SEAM-09), the local owned relay
            nonce: nonce.to_vec(),
            channel_binding_proof: proof,
            trust_bundle_generation: BED_TRUST_BUNDLE_GENERATION,
            service_cert_chain: ident.chain.clone(),
            cap_key_share: our_share.to_vec(),
        }),
        cap_key_id: cap_key_id.get(),
        permit_key_ref: Vec::new(),
        permit_key: Vec::new(),
        permit_key_generation: 0,
    };
    // SEAM-08 OD-RPC-08: the permit key enters the ack only through write_to_ack
    permit_key.write_to_ack(&mut ack);
    let body = Zeroizing::new(ack.encode_to_vec());
    drop(ack); // HelloAck wipes its permit key on drop
    let Ok(len) = u32::try_from(body.len()) else {
        conn.refuse(internal(), "ack size");
        return None;
    };
    let Ok(header) = FrameHeader::new(FrameType::HelloAck, 0, 0, len, conn.session.decode_limits())
    else {
        conn.refuse(internal(), "ack size");
        return None;
    };
    if !conn.send_frame(&header, &body) {
        return None;
    }
    drop(body);
    if conn.session.hello_verified(negotiated, conn.now()).is_err() {
        conn.refuse(internal(), "hello order");
        return None;
    }
    // step 5: HELLO_FINISH, the next frame (the machine refuses anything else before Ready)
    let Recv::Frame(h, n) = conn.recv(stop) else {
        return None;
    };
    if conn.feed(h, n) {
        conn.wipe(n);
        return None;
    }
    if h.frame_type() != FrameType::HelloFinish {
        conn.wipe(n);
        conn.refuse(
            hello_refusal(hello::HelloError::Undecodable),
            "not a HELLO_FINISH",
        );
        return None;
    }
    let finish = hello::validate_hello_finish(conn.body(n));
    conn.wipe(n);
    let finish = match finish {
        Ok(f) => f,
        Err(hello::HelloError::MissingProof | hello::HelloError::ProofLength) => {
            // SEAM-08 INV-RPC-18: a missing, empty or oversized proof is ID_KEY_POSSESSION_FAILED (§3.6 rule 15)
            conn.refuse(id_refusal(IdCode::KeyPossessionFailed), "lb proof");
            return None;
        }
        Err(e) => {
            conn.refuse(hello_refusal(e), "HELLO_FINISH invalid");
            return None;
        }
    };
    let lb_fields = TranscriptFields {
        // SEAM-13 INV-ID-57: the lb's own credentials as the kernel reports them, over the same path (§3.14)
        transport_binding: peer_binding::unix_transport_binding(
            &ctx.socket_path,
            cred.uid,
            cred.gid,
            lb_pid,
        ),
        ..ours_fields
    };
    // SEAM-13 INV-ID-55: the transcript is rebuilt with the lb's side (Initiator), so a reflected proof never verifies
    if peer_binding::verify_proof(
        &lb.spki,
        &lb_fields,
        SignerSide::Initiator,
        vh.trust_bundle_generation.get(),
        &finish.channel_binding_proof,
    )
    .is_err()
    {
        conn.refuse(id_refusal(IdCode::KeyPossessionFailed), "lb proof");
        return None;
    }
    // SEAM-08 INV-RPC-18: Ready only now, after the initiator's proof verified (§3.6 rule 15)
    if conn.session.finish_verified(conn.now()).is_err() {
        conn.refuse(internal(), "finish order");
        return None;
    }
    conn.size_buffer();
    Some(ReadyKeys {
        _cap_key: cap_key,
        _permit_key: permit_key,
    })
}

/// Answers a REQUEST before D9-1 serves any method: `METHOD_UNSUPPORTED` with a SEAM-20 `ErrorStatus`, never OK
/// (plan §6: status 8 over `DECLINED_INELIGIBLE`, which would invite the lb to try an alternate for a method no
/// storage serves yet).
fn answer_unsupported(conn: &mut Conn, stream_id: u64) -> bool {
    // SEAM-08 INV-RPC-05: an unserved method is refused, never stripped or answered as success
    let e = NvStxError::builder(err::ERR_UNSUPPORTED).build();
    let body = proto::ResponseEnvelope {
        status: RpcStatus::MethodUnsupported.to_wire(),
        error: Some(e.to_status().into()),
        required: None,
        body: None,
    }
    .encode_to_vec();
    let Ok(len) = u32::try_from(body.len()) else {
        return false;
    };
    let Ok(h) = FrameHeader::new(
        FrameType::Response,
        END_STREAM,
        stream_id,
        len,
        conn.session.decode_limits(),
    ) else {
        return false;
    };
    if !conn.send_frame(&h, &body) {
        return false;
    }
    conn.session.local_end(stream_id).is_ok()
}

/// The Ready loop (plan §3 steps 7-8).
fn serve(conn: &mut Conn, stop: &AtomicBool) {
    loop {
        match conn.recv(stop) {
            Recv::Closed => return,
            Recv::Stop => {
                // GOAWAY, then close: no stream carries work before D9-1, so there is nothing to drain
                let now = conn.now();
                let goaway = conn.session.start_drain(GoAwayReason::Drain, now);
                let _ = conn.exec(goaway);
                return;
            }
            Recv::Frame(h, n) => {
                let closed = conn.feed(h, n);
                conn.wipe(n);
                if closed {
                    return;
                }
                let id = h.stream_id();
                // a REQUEST the machine accepted opened a stream; one it ignored (after our GOAWAY) did not
                if h.frame_type() == FrameType::Request
                    && conn.session.open_streams().contains(&id)
                    && !answer_unsupported(conn, id)
                {
                    return;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: u32 = 1001;
    /// The Linux default `/proc/sys/kernel/overflowuid`.
    const OVERFLOW: u32 = 65_534;

    fn cred(uid: u32, pid: i32) -> PeerCred {
        PeerCred { pid, uid, gid: 7 }
    }

    #[test]
    fn the_peer_must_run_as_storages_own_uid() {
        // PRESERVE: storage's own, mapped uid; its pid as u32
        assert_eq!(admit_peer(ME, OVERFLOW, cred(ME, 4242)), Ok(4242));
        // DENY: another uid (root included), whatever its gid or pid
        for uid in [0, ME + 1, OVERFLOW, u32::MAX] {
            assert_eq!(
                admit_peer(ME, OVERFLOW, cred(uid, 4242)),
                Err(PeerRefusal::OtherUid)
            );
        }
        // DENY: a pid that does not convert
        assert_eq!(
            admit_peer(ME, OVERFLOW, cred(ME, -1)),
            Err(PeerRefusal::BadPid)
        );
    }

    #[test]
    fn an_unmapped_storage_admits_no_peer() {
        // DENY: storage's own uid is the overflow uid (an unmapped user namespace), so an unmapped peer, root's
        // included, reads as the same uid: refused even though peer uid == own uid
        assert_eq!(
            admit_peer(OVERFLOW, OVERFLOW, cred(OVERFLOW, 4242)),
            Err(PeerRefusal::Unmapped)
        );
        // PRESERVE pair: the same peer and pid with a mapped uid view
        assert_eq!(admit_peer(ME, OVERFLOW, cred(ME, 4242)), Ok(4242));
    }

    #[test]
    fn storages_offer_is_the_agreed_one() {
        let o = local_hello().expect("offer");
        // nv-stx8's agreement (plan §7): CORE_V1 required; local-owned and permit-sha256 supported; no bit 15
        assert_eq!(o.offer.required(), FeatureSet::EMPTY.with(Feature::CORE_V1));
        let s = o.offer.supported();
        assert!(s.contains(Feature::CORE_V1));
        assert!(s.contains(Feature::TRANSPORT_LOCAL_OWNED));
        assert!(s.contains(Feature::PERMIT_SHA256));
        assert!(!s.contains(Feature::META_POLICY_STATE));
        assert_eq!(o.role, ServiceRole::Storage);
    }

    #[test]
    fn a_session_slot_is_released_when_its_thread_panics() {
        let active = Arc::new(AtomicUsize::new(0));
        let mut slots: Vec<SessionSlot> = (0..MAX_SESSIONS)
            .map(|_| SessionSlot::claim(&active).expect("a free slot"))
            .collect();
        // DENY: a claim beyond MAX_SESSIONS is refused and leaves the count at the limit
        assert!(SessionSlot::claim(&active).is_none());
        assert_eq!(active.load(Ordering::Acquire), MAX_SESSIONS);
        // a session thread that panics while holding its slot still releases it (the unwind runs the guard)
        let one = slots.pop().expect("a held slot");
        let joined = std::thread::spawn(move || {
            let _slot = one;
            panic!("a session thread panicked");
        })
        .join();
        assert!(joined.is_err());
        assert_eq!(active.load(Ordering::Acquire), MAX_SESSIONS - 1);
        // PRESERVE: the freed slot can be claimed again, and dropping every slot returns the count to zero
        let again = SessionSlot::claim(&active).expect("the freed slot");
        drop(again);
        drop(slots);
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    fn scratch_path(tag: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(format!("/tmp/nvs-acc-{}-{tag}", std::process::id()))
    }

    /// `read_identity_file` on `path` for a public file, run on its own thread: `None` when it has not returned
    /// within 5 s (it blocked).
    fn read_public_bounded(path: &Path) -> Option<Result<Vec<u8>, String>> {
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.to_path_buf();
        std::thread::spawn(move || {
            let r = read_identity_file(&p, MAX_PEM_FILE, false, "identity.files.trust_bundle")
                .map(|b| b.to_vec())
                .map_err(|e| e.0);
            let _ = tx.send(r);
        });
        rx.recv_timeout(Duration::from_secs(5)).ok()
    }

    #[test]
    fn a_fifo_or_device_at_an_identity_path_is_refused_without_blocking() {
        let fifo = scratch_path("fifo");
        let _ = std::fs::remove_file(&fifo);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_bits_truncate(0o644),
            0,
        )
        .expect("mkfifo");
        let got = read_public_bounded(&fifo);
        let _ = std::fs::remove_file(&fifo);
        // DENY: a FIFO with no writer: the open returns at once (O_NONBLOCK) and the fstat refuses it before any read
        let got = got.expect("read_identity_file blocked opening a FIFO");
        assert!(
            matches!(&got, Err(e) if e.contains("not a regular file")),
            "FIFO: {got:?}"
        );
        // DENY: a character device (it reads as empty) is refused by the same check, not by a later parse
        let got = read_public_bounded(Path::new("/dev/null")).expect("/dev/null blocked");
        assert!(
            matches!(&got, Err(e) if e.contains("not a regular file")),
            "/dev/null: {got:?}"
        );
        // PRESERVE: a regular file at a path is read whole
        let regular = scratch_path("regular");
        std::fs::write(&regular, b"a public identity file").expect("write");
        let got = read_public_bounded(&regular);
        let _ = std::fs::remove_file(&regular);
        assert_eq!(got, Some(Ok(b"a public identity file".to_vec())));
    }
}
