//! The bed's nvrpc/1 acceptor on `storage/rpc.sock` (D36 D9-1b; plan
//! `PLANS/implementation/notes/D36-D9-1b-storage-acceptor-plan.md` §1-§7; the operator's directive of 3 November 2026
//! 22:1x: the lb's READY needs one completed nvrpc/1 session to storage).
//!
//! Built in every build (P3a of the product data path). Storage's [`Identity`] comes from the bed's `identity.files`
//! (a `bed-file-identity` build) or from the product `identity.store` ([`Identity::load_product_with_source`]: the
//! signed SEAM-13 §3.4 trust bundle). S1.23 P3b: a product start with `identity.store` runs this acceptor on that
//! identity once `product_start::check` passed at the synchronised kernel clock (SEAM-06 OD-LK-25 widened); a product
//! start without one keeps D9-1a's accept-and-close (fail closed). Per connection, in order (SEAM-08 §3.6 rules 8-15
//! through `machine::Session`, never re-implemented; SEAM-13 0.23 §3.15a "Symmetric bed checks"):
//!
//! 1. `SO_PEERCRED` ([`admit_peer`], by the process's [`PeerRule`]): on the bed the peer runs as storage's own uid; in
//!    a product build it runs as the `nvstx-lb` account's uid, never storage's own (SEAM-09 OD-TR-05); else close with
//!    no bytes; at most the lb pool ([`max_sessions`]) plus the C4 peer budget sessions, a further connection closed at
//!    once (S5.6-3a-R1: each session is then charged to its role's budget at HELLO, [`session_budget`]);
//! 2. HELLO within the 5 s handshake deadline (`SessionConfig::hello_timeout_ms`, enforced by `Session::poll`);
//! 3. the lb's chain to storage's `trust_bundle` (clientAuth), its decision bound to that leaf, role `Lb`, the
//!    `admission_ref` naming it, then `negotiate_hello` with storage's own offer;
//! 4. the session capability key is derived, then HELLO_ACK with storage's admission, permit key and proof;
//! 5. HELLO_FINISH: the lb's proof over `leaf_spki(lb leaf)` with the initiator's side and the lb's `SO_PEERCRED`
//!    transport binding, then `finish_verified` (Ready);
//! 6. serve: PING and liveness through the machine; a REQUEST is answered `METHOD_UNSUPPORTED` (no method is served
//!    before D9-1); on stop, GOAWAY then close. Q8: in a `bed-config-source` build whose config names a bed metadata
//!    source, a META host exists ([`MetaServe`], `crate::meta_host`): the offer adds SEAM-08 bit 15 (supported, never
//!    required) and a REQUEST for service META is answered by CP-019's `LbAdapter::serve_meta` ([`answer_meta`]), for
//!    the lb node the verified admission decision names. Every other service is unchanged.
//!
//! Every refusal after the uid check sends one SESSION_ERROR and closes. The receive buffer is zeroized after every
//! frame; the permit key and the capability key are zeroized on drop. Logs carry the reason class only.

use std::io::IoSlice;
use std::num::{NonZeroU32, NonZeroU64};
use std::os::fd::{AsFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_auth::capability::{CapKeyShare, SessionCapKey};
use nv_stx_errors::{NvStxError, auz, err, id, registry, rpc};
use nv_stx_identity::cert::{self, CertificateDer, KeyUsage, TrustAnchor, UnixTime};
#[cfg(feature = "bed-file-identity")]
use nv_stx_identity::decision::signers::decode_admission_signers;
use nv_stx_identity::decision::{
    DecisionKind, MemberKey, VerifiedDecision, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::IdCode;
#[cfg(feature = "bed-file-identity")]
use nv_stx_identity::keystore::Pkcs8KeyStore;
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};
use nv_stx_identity::names;
use nv_stx_identity::peer_binding::{
    self, Endpoint, SignerSide, TranscriptFields, Transport as BindingTransport,
};
use nv_stx_identity::service_identity::{self, ServiceIdentitySource};
use nv_stx_identity::svcadmit::served_not_after_ok;
use nv_stx_identity::trust::{Capability, Plane, cert_spki_sha256};
use nv_stx_rpc::exec::{ExecError, service};
use nv_stx_rpc::features::{Feature, FeatureSet};
use nv_stx_rpc::frame::{
    self, DecodeLimits, Disposition, END_STREAM, FrameHeader, FrameType, HARD_MAX_FRAME_BODY,
    HEADER_LEN,
};
use nv_stx_rpc::hello::{self, LocalHello, Transport, ValidHello};
use nv_stx_rpc::machine::{Action, GoAwayReason, Phase, Session, SessionConfig, session_error_for};
use nv_stx_rpc::meta::{self, MetaRequest};
use nv_stx_rpc::permit::PermitKey;
use nv_stx_rpc::proto;
use nv_stx_rpc::session::{Limits, Offer, Side, Versions};
use nv_stx_rpc::status::RpcStatus;
use nv_stx_transport::local_ipc::peer::PeerCred;
use nv_stx_transport::local_ipc::seqpacket::{SeqpacketError, SeqpacketListener, SeqpacketSocket};
use nv_stx_types::ServiceInstanceRef;
use nv_stx_types::id::NodeId;
use nv_stx_types::topology::ServiceRole;
use prost::Message;
use rustix::event::{PollFd, PollFlags, Timespec};
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "bed-file-identity")]
use nv_stx_net::proc_ids::OwnerRefusal;
use nv_stx_net::proc_ids::{self, ProcessIds};

#[cfg(feature = "bed-file-identity")]
use crate::config::IdentityFiles;
use crate::config::{FeedConfig, IdentityStore, KeyFileFacts, TopologyValues, check_key_facts};
use crate::own_admission::{self, verify_with_feed};
use nv_stx_config::readiness::AdvisoryCode;
use nv_stx_identity::revocation::client::{self, FeedClient, FeedClientConfig, FeedVoter};
use nv_stx_identity::revocation::watch::{self, RevocationCheck};

/// At most this many concurrent sessions (plan §3 step 1); a further connection is closed at once. D9-4c PILOT: 40 on
/// the card, so the lb's exec pool of up to 32 sessions (T1-37's concurrent tiers) fits with room to spare. q114
/// (operator decision, 12 November 2026: "48 on big hosts only"): a generic-host build (the `generic` feature, the
/// SEAM-19 §3.28 profile) on a big host (`pools::host_is_big`, the lb's #2188 bounds) holds 56, for the lb's 48 exec
/// sessions and its 4 META-only ones with room to spare; every smaller generic host keeps the card's 40. Pure.
pub(crate) const fn max_sessions_for(big_generic: bool) -> usize {
    if big_generic { 56 } else { 40 }
}

/// This process's session limit: [`max_sessions_for`] this host (`pools::big_generic_host`, read once). A build
/// without the pool provider (`provider-cp-014`, the zero-provider build) has no GET pool and keeps 40.
pub(crate) fn max_sessions() -> usize {
    #[cfg(feature = "provider-cp-014")]
    let big_generic = crate::pools::big_generic_host();
    #[cfg(not(feature = "provider-cp-014"))]
    let big_generic = false;
    max_sessions_for(big_generic)
}
/// The key name of storage's file-backed service key in its one-key store.
pub(crate) const KEY_NAME: &str = "storage-service";
/// SEAM-13 §3.15a: until a `TrustBundle` exists both sides send and sign with trust-bundle generation 1.
#[cfg(feature = "bed-file-identity")]
const BED_TRUST_BUNDLE_GENERATION: u64 = 1;
/// The audience a service decision on the nvrpc/1 plane lists (SEAM-13 §3.15a).
const PEER_AUDIENCE: &str = own_admission::PEER_AUDIENCE;
/// How long a blocked wait sleeps before it re-checks the stop flag, the session timer and (CT-ID-12) the feed's
/// revocation of the lb.
const POLL_SLICE_MS: i64 = 200;
// SEAM-13 INV-ID-11: (CT-ID-12) the receive slice is the revocation check's period while a session waits, so it must not
// exceed the close budget (`watch::WATCH_TICK`)
const _: () = assert!(
    POLL_SLICE_MS > 0 && (POLL_SLICE_MS as u128) <= watch::WATCH_TICK.as_millis(),
    "the receive slice bounds CT-ID-12's close: it must not exceed watch::WATCH_TICK"
);

/// Lower-case hex of an identifier, for a log field.
fn hex_id(b: &[u8]) -> String {
    use core::fmt::Write as _;
    let mut s = String::with_capacity(b.len().saturating_mul(2));
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}
/// One blocking send slice (`SO_SNDTIMEO`): a send to a full socket wakes this often to check its idle bound.
const SEND_TIMEOUT: Duration = Duration::from_secs(1);
/// A send blocked on a full socket fails only after this long: SEAM-08 §3.18's 60 s exec idle, the same rule as the lb's
/// send (lane nv-stx8), so a slow but live peer under load never loses its session to a 1 s stall.
const SEND_IDLE: Duration = Duration::from_secs(60);
/// The first pause after a send the kernel refused for want of memory (`ENOBUFS`, `ENOMEM`): S6.29 arm B (i8ge, 724 GB of
/// page cache) saw 7,070 GET window sends fail with ENOBUFS, a transient shortage, and each one lost its GET.
const SHORT_FIRST: Duration = Duration::from_millis(1);
/// The longest pause between those retries (each pause doubles up to it).
const SHORT_CAP: Duration = Duration::from_millis(64);
/// How long the retries of one packet may go on (within the send's `idle` bound): past it the send fails as
/// short-of-memory, and the stream answers a retryable overload, never a lost transport.
const SHORT_BUDGET: Duration = Duration::from_secs(5);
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

/// A product identity load's refusal ([`Identity::load_product_classified`]), and whether it was the admission decision
/// itself that refused (WP-D3-17 L2a review M3: a refused agent-served decision is retryable, or in a `dev-*` domain
/// falls back to the provisioned file; a refusal of any other input stays a configuration error).
#[derive(Debug)]
pub(crate) struct LoadRefused {
    pub(crate) refused: IdentityRefused,
    /// The decision (`identity.store.admission_result` or the agent-served bytes in its place) refused.
    pub(crate) decision: bool,
}

impl LoadRefused {
    fn other(refused: IdentityRefused) -> Self {
        Self {
            refused,
            decision: false,
        }
    }

    fn decision(refused: IdentityRefused) -> Self {
        Self {
            refused,
            decision: true,
        }
    }
}

/// WP-D3-17 L2: `bytes`, verified as `v`, as storage's own decision: role `Storage`, and an agent-served one carries a
/// `not_after` at most `SERVICE_TTL_MAX_MS` + `SERVICE_TTL_SKEW_SLACK_MS` ahead of `now_ms` (the XO's skew ruling; never
/// applied to a provisioned file).
fn own_decision(
    bytes: Vec<u8>,
    v: &VerifiedDecision,
    served: bool,
    now_ms: u64,
) -> Result<OwnDecision, &'static str> {
    if !v
        .decision
        .service
        .as_ref()
        .is_some_and(|s| s.role == u64::from(STORAGE_ROLE))
    {
        return Err("not a Storage decision");
    }
    // SEAM-13 INV-ID-09: a served decision never outlives the service TTL plus the skew the check admits
    if served && !served_not_after_ok(v.decision.common.not_after_ms, now_ms) {
        return Err("its not_after is further ahead than the service TTL cap");
    }
    OwnDecision::of(bytes, v, served).ok_or("not a service decision")
}

/// WP-D3-17 L2a: `service_identity::load` over `src` with the agent-served `bytes` as its decision (no file is written
/// or read for it).
fn load_served(
    src: &ServiceIdentitySource,
    bytes: &[u8],
    now_ms: u64,
) -> Result<service_identity::ServiceIdentity, service_identity::LoadError> {
    service_identity::load_with_decision(src, ServiceRole::Storage, now_ms, bytes)
}

/// The clock an identity checks validity against: Unix milliseconds and webpki's time. The bed's is
/// [`bed_system_clock`]; a product identity takes SEAM-06 trusted time from its caller (P8), never the system clock.
pub(crate) type Clock = fn() -> (u64, UnixTime);

/// The bed's system clock (SEAM-13 0.23 §3.15a "Bed-only exception, the system clock"): Unix milliseconds and
/// webpki's time. Only in a `bed-file-identity` build; a production build uses SEAM-06 `TrustedTime` with no fallback.
#[cfg(feature = "bed-file-identity")]
#[allow(
    clippy::disallowed_methods,
    reason = "SEAM-13 §3.15a: the bed-only system clock; production uses TrustedTime"
)]
pub(crate) fn bed_system_clock() -> (u64, UnixTime) {
    // SEAM-13 INV-ID-57: the system clock is read only in a bed-file-identity build (§3.15a)
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (
        u64::try_from(d.as_millis()).unwrap_or(u64::MAX),
        UnixTime::since_unix_epoch(d),
    )
}

/// This process's effective uid and overflow uid, from SEAM-13's one reader ([`proc_ids::current`]); unreadable or
/// malformed refuses the start.
fn uids() -> Result<ProcessIds, IdentityRefused> {
    // SEAM-13 INV-ID-58: the process's ids come only from nv_stx_net::proc_ids, and a reader refusal refuses the start
    proc_ids::current()
        .map_err(|_| refused("uid view", "/proc/self/status or overflowuid unreadable"))
}

/// Reads an identity file with no symlink followed, bounded by `cap` bytes. The open never blocks (`O_NONBLOCK`: a FIFO
/// at the path would otherwise block the start until a writer appears), and anything but a regular file is refused on
/// the opened descriptor before a byte is read. A private file must also pass `check_key_facts` (regular, 0600 or
/// tighter, owned by storage's mapped uid) on that descriptor.
pub(crate) fn read_identity_file(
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
        let ids = uids()?;
        let facts = KeyFileFacts {
            regular: md.file_type().is_file(),
            mode: md.mode(),
            owner: md.uid(),
        };
        // SEAM-13 INV-ID-58: the same owner rule as the configuration check, on the descriptor actually read
        check_key_facts(facts, ids, key).map_err(|e| refused(key, e))?;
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

/// The service-plane CA certificates (`identity.files.trust_bundle`), DER: what storage's own service leaf and its
/// nvrpc/1 peers verify to. Its own type, so it is never handed where the meta-plane CA is expected (Q8).
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
pub(crate) struct ServiceAnchors(pub(crate) Vec<Vec<u8>>);

/// The meta-plane CA certificates (`identity.files.metadata_trust_bundle`), DER: what storage's meta-plane leaf
/// verifies to, and (by path) what CP-019's client verifies PD/TiKV against. Never the service-plane bundle (nv-stx
/// ruling, 5 November 2026; SEAM-13 INV-ID-25).
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
pub(crate) struct MetaAnchors(pub(crate) Vec<Vec<u8>>);

/// What storage trusts a peer's decision under: the trust domain and cluster, the verifier members' decision keys
/// (uncompressed P-256 points), and whether a development decision is refused. From the bed's signers file
/// (`identity.files`) or from the signed trust bundle (`identity.store`, P3a of the product data path).
#[derive(Clone, Debug)]
pub(crate) struct PeerTrust {
    trust_domain: String,
    cluster_id: [u8; 16],
    members: Vec<([u8; 16], Vec<u8>)>,
    require_production: bool,
}

impl PeerTrust {
    /// The bed's signers file as peer trust: its domain, cluster and member keys, development decisions accepted.
    #[cfg(feature = "bed-file-identity")]
    fn bed(signers: &nv_stx_identity::decision::signers::AdmissionSigners) -> Self {
        Self {
            trust_domain: signers.trust_domain().to_owned(),
            cluster_id: *signers.cluster_id(),
            members: signers
                .member_keys()
                .iter()
                .map(|k| (k.member_id, k.public_key.to_vec()))
                .collect(),
            // SEAM-13 INV-ID-56: the bed's signers file is a dev-* trust root; its decisions are development ones
            require_production: false,
        }
    }

    fn member_keys(&self) -> Vec<MemberKey<'_>> {
        self.members
            .iter()
            .map(|(id, point)| MemberKey {
                member_id: *id,
                public_key: point,
            })
            .collect()
    }
}

/// Storage's verified identity, loaded once before READY (plan §2): from the bed's `identity.files` or, in every
/// build, from the product `identity.store` (the signed trust bundle, P2/P3a of the product data path).
pub(crate) struct Identity {
    chain: Vec<Vec<u8>>,
    anchors: Vec<TrustAnchor<'static>>,
    service_anchors: ServiceAnchors,
    meta_anchors: MetaAnchors,
    /// Shared with the T1 audit sealer (WP-D0-11 (e) slice 2c-2), which signs with the same `svc` leaf key.
    keystore: Arc<dyn ServiceKeyStore + Send + Sync>,
    peers: PeerTrust,
    /// The trust-bundle generation storage signs and sends (SEAM-08 HELLO key `trust_bundle_generation`).
    bundle_generation: u64,
    /// The time every validity check reads (§3.15a's bed clock, or the product's trusted time).
    clock: Clock,
    /// How the clock is named in logs.
    clock_label: &'static str,
    /// WP-D3-17 L2: storage's current own decision (the one loaded at start, then each agent-served one that passed
    /// [`Identity::check_own`]), shared with [`OwnAdmission`] and every session's per-Dispatch check.
    held: Arc<HeldDecision>,
    /// Storage's node, from its verified decision; every later decision must name it.
    node_id: [u8; 16],
    /// S4.17 (a1): the verifier's revocation feed, when `[identity.feed]` is configured ([`Identity::start_feed`]).
    /// Shared with [`OwnAdmission`], which reads storage's own admission against it.
    feed: Option<Arc<RunningFeed>>,
    /// WP-D3-17 L2b (the XO's HIGH 2): the verifier members' feed-signing keys `[identity.feed]` voters must name, each
    /// once: the bed's signers file (one key set for decisions and the feed, SEAM-13 §3.15a), or the product bundle's
    /// `feed-sign` members (SEAM-13 §3.3 item 8, r11: each answer under its member's own feed-signing key).
    feed_keys: FeedKeys,
    /// WP-D3-17 L2b, the SEAM-19 key owner's condition (b): no `[identity.feed]` in this `dev-*` trust domain, shown as
    /// the advisory `revocation_feed_unconfigured` ([`Identity::configure_feed`]).
    feed_unconfigured: bool,
}

/// Where an identity's feed-signing keys come from ([`Identity::start_feed`]).
#[derive(Clone, Debug)]
struct FeedKeys {
    /// `(member_id, uncompressed P-256 point)`, one per member.
    members: Vec<([u8; 16], Vec<u8>)>,
    /// What the members are, for a refusal ("admission_signers" or "trust bundle feed-sign").
    source: &'static str,
    /// The product rule: `identity.feed.cluster_id` must be the verified bundle's cluster (the agent's rule,
    /// `kms_relay::source::voters`). The bed's feed cluster is the verifier's development cluster, as before.
    same_cluster: bool,
}

/// Storage's own decision as verified (WP-D3-17 L2): the bytes HELLO_ACK presents and the fields every reader takes
/// from the same verification, so one snapshot ([`HeldDecision::current`]) is always self-consistent.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct OwnDecision {
    bytes: Vec<u8>,
    admission_id: [u8; 16],
    generation: u64,
    /// Key 7: the node it admits.
    node_id: [u8; 16],
    /// D9-4: key 30's device `AdmissionId` and key 33 (the holder digest's input).
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    device_admission: [u8; 16],
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    service_key_spki_sha256: [u8; 32],
    /// WP-M0-20 task 4c: its mode (key 20) and `development_epoch` (key 38), the node mode storage's data-KMS `HELLO`
    /// sends (WP-D3-17 L2: the current decision's, so they follow a refresh).
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    decision_mode: nv_stx_identity::decision::DecisionMode,
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    development_epoch: u64,
    issued_at_ms: u64,
    not_after_ms: u64,
    /// Whether the agent served it (never a provisioned file).
    served: bool,
    /// (CT-ID-12) The feed's revocation check of this decision, built with it ([`ExecAdmission::own_revoked`]); `None`
    /// only for the unit tests' hand-built decisions.
    revocation: OwnRevocation,
}

/// The revocation check of storage's own decision. Two are equal when they hold the same decision (the check's latch and
/// cache are not part of the decision's identity).
#[derive(Clone, Debug)]
pub(crate) struct OwnRevocation(Option<Arc<RevocationCheck>>);

impl PartialEq for OwnRevocation {
    fn eq(&self, other: &Self) -> bool {
        self.0.as_ref().map(|c| c.decision()) == other.0.as_ref().map(|c| c.decision())
    }
}

impl Eq for OwnRevocation {}

impl core::fmt::Debug for OwnDecision {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: never the decision bytes
        f.debug_struct("OwnDecision")
            .field("generation", &self.generation)
            .field("not_after_ms", &self.not_after_ms)
            .field("served", &self.served)
            .finish_non_exhaustive()
    }
}

impl OwnDecision {
    /// The decision `v` verified from `bytes`.
    fn of(bytes: Vec<u8>, v: &VerifiedDecision, served: bool) -> Option<Self> {
        let svc = v.decision.service.as_ref()?;
        let c = &v.decision.common;
        Some(Self {
            bytes,
            admission_id: c.admission_id,
            generation: c.generation,
            node_id: c.node_id,
            device_admission: svc.device_decision.0,
            service_key_spki_sha256: svc.service_key_spki_sha256,
            decision_mode: c.mode,
            development_epoch: svc.development_epoch,
            issued_at_ms: c.issued_at_ms,
            not_after_ms: c.not_after_ms,
            served,
            revocation: OwnRevocation(Some(Arc::new(RevocationCheck::new(v.decision.clone())))),
        })
    }

    /// The decision's `not_after_ms` (read by the product start tests).
    #[cfg_attr(any(not(test), feature = "bed-file-identity"), allow(dead_code))]
    pub(crate) fn not_after_ms(&self) -> u64 {
        self.not_after_ms
    }

    /// Whether the agent served it (read by the product start tests).
    #[cfg_attr(any(not(test), feature = "bed-file-identity"), allow(dead_code))]
    pub(crate) fn served(&self) -> bool {
        self.served
    }

    /// S4.18 F1 (nv-stx3's SEAM-19 ruling, 21 November 2026; R10a): whether this decision puts storage in development
    /// for a `development_loopback` backup destination at `now_ms` (the identity's clock): the agent served it (never a
    /// provisioned file), its mode (key 20) is development, its `development_epoch` (key 38) is above 0 and it has not
    /// expired (`now_ms` below its `not_after`; a 0 reading is no time and refuses). Read through
    /// `scc_metadata::backup_policy::BackupDevelopment` on every call, never cached.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn backup_development(&self, now_ms: u64) -> bool {
        // SEAM-19 INV-DEP-14: development comes from the agent's signed decision at a live epoch, never a local file,
        // configuration key or request field
        self.served
            && self.decision_mode == nv_stx_identity::decision::DecisionMode::Development
            && self.development_epoch > 0
            // SEAM-13 INV-ID-09: valid only while now < not_after; a refused refresh never extends it
            && now_ms != 0
            && now_ms < self.not_after_ms
    }
}

/// The current [`OwnDecision`] and its `not_after_ms`: a reader takes one snapshot, and the per-Dispatch check reads
/// only the atomic (SEAM-13 INV-ID-31: O(1), no signature check per request).
pub(crate) struct HeldDecision {
    current: std::sync::RwLock<Arc<OwnDecision>>,
    not_after_ms: AtomicU64,
}

impl core::fmt::Debug for HeldDecision {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldDecision")
            .field("current", &self.current())
            .finish()
    }
}

impl HeldDecision {
    fn new(d: OwnDecision) -> Self {
        Self {
            not_after_ms: AtomicU64::new(d.not_after_ms),
            current: std::sync::RwLock::new(Arc::new(d)),
        }
    }

    /// The current decision.
    pub(crate) fn current(&self) -> Arc<OwnDecision> {
        Arc::clone(
            &self
                .current
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Replaces the current decision with `d` (already checked in full).
    fn swap(&self, d: OwnDecision) {
        let not_after = d.not_after_ms;
        *self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(d);
        self.not_after_ms.store(not_after, Ordering::Release);
    }

    /// The current decision's `not_after_ms`.
    pub(crate) fn not_after_ms(&self) -> u64 {
        self.not_after_ms.load(Ordering::Acquire)
    }
}

/// WP-M0-20 task 4c: what storage's data-KMS client presents ([`Identity::kms_client`]).
#[cfg(feature = "data-path")]
pub(crate) struct KmsClientIdentity {
    /// Storage's own `svc` chain, DER, leaf first.
    pub(crate) chain: Vec<Vec<u8>>,
    /// The TLS signer over storage's role key store.
    pub(crate) signer: nv_stx_identity::tls::mgmt::KeyStoreTlsKey,
    /// Storage's own signed admission result.
    pub(crate) admission_result: Vec<u8>,
    /// That decision's mode (key 20), verified at load: the node mode the `HELLO` sends.
    pub(crate) mode: nv_stx_identity::decision::DecisionMode,
    /// That decision's `development_epoch` (key 38).
    pub(crate) development_epoch: u64,
}

/// The running feed client and its rule 3 bound (WP-D3-17 L2b: the stale alert's threshold, never a refusal), in a
/// bed or a product build (the XO's HIGH 2).
pub(crate) struct RunningFeed {
    client: FeedClient,
    max_staleness_ms: u64,
    /// The SEAM-19 key owner's condition 3: the last own decision loaded or refreshed lives no longer than the threshold.
    lifetime_short: AtomicBool,
}

impl RunningFeed {
    /// The readiness advisories the feed adds now (WP-D3-17 L2b): the stale alert, and the lifetime check's. Advisories,
    /// never reasons (the SEAM-19 key owner's condition (a)).
    fn advisories(&self) -> Vec<AdvisoryCode> {
        let mut r = Vec::new();
        if self.client.is_stale() {
            r.push(watch::FEED_STALE_ADVISORY);
        }
        if self.lifetime_short.load(Ordering::Relaxed) {
            r.push(watch::STALENESS_NOT_BELOW_LIFETIME_ADVISORY);
        }
        r
    }

    /// The lifetime check (the SEAM-19 key owner's condition 3) on an own decision just loaded or refreshed.
    fn check_lifetime(&self, issued_at_ms: u64, not_after_ms: u64) {
        let short =
            watch::check_lifetime(self.max_staleness_ms, issued_at_ms, not_after_ms).is_some();
        self.lifetime_short.store(short, Ordering::Relaxed);
    }
}

/// WP-D3-17 L2b: what the revocation feed adds to storage's readiness: the running feed, or (a `dev-*` trust domain with
/// no `[identity.feed]`) none and the advisory `revocation_feed_unconfigured`. Taken from the identity before it moves
/// into the acceptor ([`Identity::feed_state`]).
#[derive(Clone, Default)]
pub(crate) struct FeedState {
    feed: Option<Arc<RunningFeed>>,
    unconfigured: bool,
}

impl FeedState {
    /// The advisories now (the SEAM-19 key owner's condition (a): never readiness reasons).
    pub(crate) fn advisories(&self) -> Vec<AdvisoryCode> {
        let mut r = self
            .feed
            .as_deref()
            .map(RunningFeed::advisories)
            .unwrap_or_default();
        if self.unconfigured {
            r.push(AdvisoryCode::RevocationFeedUnconfigured);
        }
        r
    }
}

/// WP-D3-17 L2b: the `STATUS=` part naming the revocation feed's advisories (`revocation_feed_stale`, the lifetime
/// check's, `revocation_feed_unconfigured`), empty when there are none. An advisory never makes storage not ready (the
/// SEAM-19 key owner's condition (a)). S4.17's q122 follow-up: the agent reads them back from this unit's
/// `StatusText` into `GET /v1/readiness` `data.advisories` (`AdvisoryCode::status_part`/`from_status`).
#[cfg(test)]
pub(crate) fn feed_status(state: &FeedState) -> String {
    advisory_status(state, false, false)
}

/// [`feed_status`] with storage's other advisory: `audit_spool_unavailable` when the exec server's S1 audit spool did
/// not open (SEAM-18 §3.7 "Failure": storage readiness reports it; nv-stx2's MINOR, XO ruling of 18 November 2026). It
/// is an alert, never a reason: the data path still serves, and only audited work is refused. Its one `advisories:`
/// part keeps [`AdvisoryCode::ALL`] order. (S4.32 S6r) `protection_rows_lost`: this node's lost-rows census counted a
/// row of some namespace that no live node can serve (`exec::lost_rows`); payload free, an alert only.
pub(crate) fn advisory_status(
    state: &FeedState,
    audit_spool_unavailable: bool,
    protection_rows_lost: bool,
) -> String {
    let mut r = state.advisories();
    if audit_spool_unavailable {
        r.push(AdvisoryCode::AuditSpoolUnavailable);
    }
    if protection_rows_lost {
        r.push(AdvisoryCode::ProtectionRowsLost);
    }
    if r.is_empty() {
        String::new()
    } else {
        // S4.17: the one form the agent reads back into `GET /v1/readiness` `data.advisories`
        format!("; {}", AdvisoryCode::status_part(&r))
    }
}

/// The feed client's clock: [`bed_system_clock`], the named bed stand-in for SEAM-06 trusted time (SEAM-13 §3.15a's
/// bed-only system clock). A production consumer passes `QualifiedNow.upper` (`product_start::synced_ms`).
#[cfg(feature = "bed-file-identity")]
pub(crate) fn bed_feed_clock() -> u64 {
    bed_system_clock().0
}

/// Storage's own admission "now" (SEAM-13 §3.10 rule 2 at its identity's clock), the wrapper over
/// [`own_admission::admitted_at`]: the signed `admission_result` loaded at start, re-verified on EVERY call (never a
/// cached answer), so a crash replay's recovery context (`exec::bench_replay`) is minted only while this instance is
/// admitted. Built by [`Identity::own_admission`] after the feed started. P3a: the same probe over a product identity
/// (the bundle's admission members, production outside `dev-*`, its injected clock) is #1745 M4's product probe.
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
pub(crate) struct OwnAdmission {
    /// WP-D3-17 L2: the identity's current decision, read on every call (a reload is seen without a restart).
    held: Arc<HeldDecision>,
    /// The admission-signer trust (the bed's signers file, or the product bundle's members).
    peers: PeerTrust,
    /// The identity's clock: the bed's §3.15a stand-in, or the product's trusted time.
    clock: Clock,
    clock_label: &'static str,
    /// SHA-256 of storage's own leaf SPKI: the key the decision binds (key 33).
    presented_spki_sha256: Option<[u8; 32]>,
    feed: Option<Arc<RunningFeed>>,
}

impl core::fmt::Debug for OwnAdmission {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: never the decision bytes
        f.debug_struct("OwnAdmission")
            .field("current", &self.held.current())
            .field("feed", &self.feed.is_some())
            .finish_non_exhaustive()
    }
}

#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
impl OwnAdmission {
    /// Storage's admission if its own decision verifies now, `Err` (logged at warn with the generation and the
    /// reason) when it expired, the running feed's applied entries revoke it, or it no longer verifies. A stale feed is
    /// the watch's alert, never a refusal (q122, WP-D3-17 L2b).
    /// Time is the identity's clock: on a bed [`bed_system_clock`], the SEAM-13 §3.15a stand-in for trusted time.
    pub(crate) fn admitted_now(
        &self,
    ) -> Result<nv_stx_types::context::AdmissionRef, own_admission::NotAdmitted> {
        // SEAM-13 INV-ID-57: the identity's clock (the bed's §3.15a stand-in, or a product path's SEAM-06 time)
        let (now_ms, _) = (self.clock)();
        let keys = self.peers.member_keys();
        let inputs = own_admission::OwnInputs {
            trust_domain: &self.peers.trust_domain,
            cluster_id: self.peers.cluster_id,
            member_keys: &keys,
            require_production: self.peers.require_production,
            presented_spki_sha256: self.presented_spki_sha256,
        };
        // WP-D3-17 L2: one snapshot of the current decision for this answer
        let current = self.held.current();
        let answer = match &self.feed {
            // SEAM-13 INV-ID-56: no feed configured, expiry only
            None => own_admission::admitted_at(
                &current.bytes,
                &inputs,
                now_ms,
                own_admission::Revocation::NotConfigured,
            ),
            // SEAM-13 INV-ID-10: the configured feed's applied entries (its own node or decision revoked refuses); a
            // stale feed is the watch's alert, never a refusal here (WP-D3-17 L2b)
            Some(f) => f.client.with_view(|view| {
                own_admission::admitted_at(
                    &current.bytes,
                    &inputs,
                    now_ms,
                    own_admission::Revocation::Feed { view },
                )
            }),
        };
        self.logged(answer, current.generation)
    }

    /// `answer`, a refusal logged at warn (the generation and the reason, never the decision bytes).
    fn logged(
        &self,
        answer: Result<nv_stx_types::context::AdmissionRef, own_admission::NotAdmitted>,
        generation: u64,
    ) -> Result<nv_stx_types::context::AdmissionRef, own_admission::NotAdmitted> {
        match answer {
            Ok(a) => Ok(a),
            Err(why) => {
                tracing::warn!(
                    generation,
                    reason = why.reason(),
                    clock = self.clock_label,
                    "storage's own admission is not current; no recovery context is minted"
                );
                Err(why)
            }
        }
    }
}

#[cfg(all(test, feature = "bed-config-source"))]
impl OwnAdmission {
    /// A probe over a unit test's decision and signers, with no feed (the feed's paths are tested on
    /// [`own_admission::admitted_at`] directly), on the bed clock.
    pub(crate) fn unit_probe(
        admission_result: Vec<u8>,
        signers: nv_stx_identity::decision::signers::AdmissionSigners,
        presented_spki_sha256: [u8; 32],
        generation: u64,
    ) -> Self {
        Self {
            held: Arc::new(HeldDecision::new(OwnDecision {
                bytes: admission_result,
                admission_id: [0; 16],
                generation,
                node_id: [0; 16],
                device_admission: [0; 16],
                service_key_spki_sha256: presented_spki_sha256,
                decision_mode: nv_stx_identity::decision::DecisionMode::Development,
                development_epoch: 0,
                issued_at_ms: 0,
                not_after_ms: 0,
                served: false,
                revocation: OwnRevocation(None),
            })),
            peers: PeerTrust::bed(&signers),
            clock: bed_system_clock,
            clock_label: "system-bed",
            presented_spki_sha256: Some(presented_spki_sha256),
            feed: None,
        }
    }
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // SEAM-13 INV-ID-14: no key material; the admission names only
        f.debug_struct("Identity")
            .field("certificates", &self.chain.len())
            .field("anchors", &self.anchors.len())
            .field("admission_generation", &self.held.current().generation)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Loads and checks storage's own bed identity (SEAM-13 0.23 §3.15a load-time check, refusal-only): the signers
    /// file decodes; the trust bundle gives anchors; the key's SPKI is the leaf's (A4); storage's own decision verifies
    /// bound to its own leaf with role `Storage`; the `admission_ref` is derived from it, never configured.
    #[cfg(feature = "bed-file-identity")]
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn load(files: &IdentityFiles) -> Result<Self, IdentityRefused> {
        Self::load_with_agent(files, None)
    }

    /// [`Identity::load`], asking the agent on `agent` (`agent.svcadmit.local`) for storage's decision first (WP-D3-17
    /// L2). A bed's signers file is always `dev-*` (INV-ID-56), so without an agent decision, or with one that fails
    /// the check (logged), the provisioned `identity.files.admission_result` is the decision.
    #[cfg(feature = "bed-file-identity")]
    pub(crate) fn load_with_agent(
        files: &IdentityFiles,
        agent: Option<&Path>,
    ) -> Result<Self, IdentityRefused> {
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
        let service_anchors = ServiceAnchors(
            cert::pem_certificates(&bundle)
                .map_err(|e| refused("identity.files.trust_bundle", e))?
                .into_iter()
                .map(|c| c.as_ref().to_vec())
                .collect(),
        );
        // Q8 (nv-stx ruling, 5 November 2026): the meta-plane CA, under trust_bundle's file rules (no symlink, a regular
        // file, read without blocking) and parsed as anchors here, so a bad file refuses the start (78) in every bed
        // build, whether or not a META host is built
        let meta_bundle = read_identity_file(
            files.metadata_trust_bundle.path(),
            MAX_PEM_FILE,
            false,
            "identity.files.metadata_trust_bundle",
        )?;
        cert::trust_anchors(&meta_bundle)
            .map_err(|e| refused("identity.files.metadata_trust_bundle", e))?;
        let meta_anchors = MetaAnchors(
            cert::pem_certificates(&meta_bundle)
                .map_err(|e| refused("identity.files.metadata_trust_bundle", e))?
                .into_iter()
                .map(|c| c.as_ref().to_vec())
                .collect(),
        );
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
        // WP-D3-17 L2: the agent's decision first, under the same check as the file's plus the TTL cap
        let served = agent
            .and_then(|socket| {
                crate::svcadmit_client::Fetcher::new(socket.to_path_buf(), &key_spki)
            })
            .and_then(|f| {
                f.fetch_at_start(
                    &|m| keystore.sign(KEY_NAME, m).ok(),
                    crate::svcadmit_client::START_WAIT,
                )
            })
            .and_then(|bytes| {
                let checked = verify_decision(&bytes, &ctx)
                    .map_err(|e| e.code().as_str())
                    .and_then(|v| own_decision(bytes.clone(), &v, true, now_ms));
                checked
                    .map_err(|reason| {
                        tracing::warn!(
                            reason,
                            "service admission: the agent's decision fails storage's check; the provisioned file is \
                             used (a dev-* bed)"
                        );
                    })
                    .ok()
            });
        let own = match served {
            Some(own) => own,
            None => {
                let admission_result = read_identity_file(
                    &files.admission_result,
                    u64::try_from(hello::MAX_ADMISSION_RESULT).unwrap_or(u64::MAX),
                    true,
                    "identity.files.admission_result",
                )?
                .to_vec();
                // SEAM-13 INV-ID-57: storage's own decision, bound to its own leaf; refusal-only, nothing cached as
                // valid
                let v = verify_decision(&admission_result, &ctx)
                    .map_err(|e| refused("identity.files.admission_result", e))?;
                own_decision(admission_result, &v, false, now_ms)
                    .map_err(|e| refused("identity.files.admission_result", e))?
            }
        };
        let node_id = own.node_id;
        drop(keys);
        tracing::info!(
            generation = own.generation,
            served = own.served,
            clock = "system-bed",
            "storage admission decision verified at load (refusal-only precheck)"
        );
        let peers = PeerTrust::bed(&signers);
        // the bed's signers file names one key set for decisions and the feed alike (SEAM-13 §3.15a)
        let feed_keys = FeedKeys {
            members: peers.members.clone(),
            source: "admission_signers",
            same_cluster: false,
        };
        Ok(Self {
            chain,
            anchors,
            service_anchors,
            meta_anchors,
            keystore: Arc::new(keystore),
            peers,
            bundle_generation: BED_TRUST_BUNDLE_GENERATION,
            clock: bed_system_clock,
            clock_label: "system-bed",
            held: Arc::new(HeldDecision::new(own)),
            node_id,
            feed: None,
            feed_keys,
            feed_unconfigured: false,
        })
    }

    /// P3a of the product data path: loads and checks storage's own product identity from `[identity.store]` at `clock`'s
    /// time (SEAM-13 §3.4; `nv_stx_identity::service_identity::load`, refusal-only): the bundle under the pinned root,
    /// storage's chain to its svc plane, the key store's key the leaf's (A4), its decision under the bundle's
    /// admission-sign members for role `Storage`. Peers are then checked against the same bundle: the svc plane minus
    /// retired CAs, the admission-sign members, and production decisions outside a `dev-*` domain. `clock` is SEAM-06
    /// trusted time (P8); until P8 only tests call this, and a start with `[identity.store]` refuses (`serve`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn load_product(
        store: &IdentityStore,
        clock: Clock,
        clock_label: &'static str,
    ) -> Result<Self, IdentityRefused> {
        Self::load_product_with_source(store, clock, clock_label).map(|(ident, _)| ident)
    }

    /// [`Identity::load_product`], also returning the verified `ServiceIdentity` it was built from (P9: the secret rings
    /// install against it, and the bootstrap statement verifies under its bundle).
    pub(crate) fn load_product_with_source(
        store: &IdentityStore,
        clock: Clock,
        clock_label: &'static str,
    ) -> Result<(Self, service_identity::ServiceIdentity), IdentityRefused> {
        Self::load_product_from(store, clock, clock_label, None)
    }

    /// [`Identity::load_product_with_source`] with storage's decision `served` by the agent in place of the provisioned
    /// `identity.store.admission_result` (WP-D3-17 L2): the same checks, plus the TTL cap on its `not_after`. `None`
    /// reads the provisioned file. Which source a start may use is `serve::product_prestart`'s rule (the file only in
    /// a `dev-*` domain), never this loader's.
    pub(crate) fn load_product_from(
        store: &IdentityStore,
        clock: Clock,
        clock_label: &'static str,
        served: Option<&[u8]>,
    ) -> Result<(Self, service_identity::ServiceIdentity), IdentityRefused> {
        Self::load_product_classified(store, clock, clock_label, served).map_err(|e| e.refused)
    }

    /// [`Identity::load_product_from`], its refusal marked when the decision itself refused (the service-identity
    /// loader's `admission_result` input, `verify_decision` or the own-decision checks), so a product start can tell a
    /// refused agent-served decision from a configuration error (WP-D3-17 L2a review M3).
    pub(crate) fn load_product_classified(
        store: &IdentityStore,
        clock: Clock,
        clock_label: &'static str,
        served: Option<&[u8]>,
    ) -> Result<(Self, service_identity::ServiceIdentity), LoadRefused> {
        let (now_ms, _) = clock();
        let src = ServiceIdentitySource {
            root_spki_sha256: store.root_spki_sha256,
            trust_bundle: store.trust_bundle.clone(),
            service_cert_chain: store.service_cert_chain.clone(),
            key_store: store.key_store.clone(),
            key_name: KEY_NAME.to_owned(),
            admission_result: store.admission_result.clone(),
            // a named residual: the held generation is not persisted yet (p3-plan "Config")
            min_bundle_generation: 0,
        };
        // SEAM-13 INV-ID-56: the product trust root is the signed bundle under the pinned root
        let si = match served {
            None => service_identity::load(&src, ServiceRole::Storage, now_ms),
            Some(bytes) => load_served(&src, bytes, now_ms),
        }
        .map_err(|e| {
            let source = if served.is_some() {
                " (agent-served)"
            } else {
                ""
            };
            let r = IdentityRefused(format!("identity.store.{}{source}: {}", e.input, e.reason));
            if e.input == "admission_result" {
                LoadRefused::decision(r)
            } else {
                LoadRefused::other(r)
            }
        })?;
        let bundle = si.bundle();
        let content = bundle.content();
        // SEAM-13 INV-ID-12: a retired CA anchors no peer (plane_anchors drops it)
        let anchors = bundle
            .plane_anchors(Plane::Svc)
            .map_err(|c| LoadRefused::other(refused("identity.store.trust_bundle", c.as_str())))?;
        let live = |plane: Plane| -> Vec<Vec<u8>> {
            bundle
                .plane(plane)
                .iter()
                .filter(|c| cert_spki_sha256(c).is_some_and(|d| !content.retired.contains(&d)))
                .cloned()
                .collect()
        };
        let chain = si.chain().to_vec();
        let leaf = chain.first().ok_or_else(|| {
            LoadRefused::other(refused(
                "identity.store.service_cert_chain",
                "no certificate",
            ))
        })?;
        // the store is reopened to share its key with the audit sealer; A4 is checked again on the reopened store
        let keystore = FileKeyStore::open(&store.key_store)
            .map_err(|e| LoadRefused::other(refused("identity.store.key_store", e)))?;
        let key_spki = keystore
            .public_key_spki(KEY_NAME)
            .map_err(|e| LoadRefused::other(refused("identity.store.key_store", e)))?;
        // SEAM-13 INV-ID-57: A4 on the store storage signs with
        if peer_binding::leaf_spki(leaf).as_deref() != Some(key_spki.as_slice()) {
            return Err(LoadRefused::other(refused(
                "identity.store.key_store",
                "its public key is not the service certificate's",
            )));
        }
        let peers = PeerTrust {
            trust_domain: bundle.trust_domain().to_owned(),
            cluster_id: bundle.cluster_id(),
            members: bundle
                .member_keys(Capability::AdmissionSign)
                .iter()
                .map(|k| (k.member_id, k.public_key.to_vec()))
                .collect(),
            // SEAM-13 INV-ID-17: a development decision only in a dev-* domain
            require_production: !names::is_dev_trust_domain(bundle.trust_domain()),
        };
        tracing::info!(
            generation = si.admission_generation(),
            bundle_generation = bundle.generation(),
            clock = clock_label,
            "storage product identity verified at load (refusal-only precheck)"
        );
        // WP-D3-17 L2: the decision's validity window and, when agent-served, its TTL cap, from the bytes the loader
        // verified (re-verified under the same members and leaf)
        let own = {
            let keys = peers.member_keys();
            let never = |_: &[u8; 16], _: u64| false;
            let ctx = VerifyContext {
                trust_domain: &peers.trust_domain,
                cluster_id: peers.cluster_id,
                audience: PEER_AUDIENCE,
                expected_kind: DecisionKind::Service,
                now_ms,
                member_keys: &keys,
                require_production: peers.require_production,
                is_revoked: &never,
                presented_spki_sha256: peer_binding::leaf_spki_sha256(leaf),
            };
            let v = verify_decision(si.admission_result(), &ctx).map_err(|e| {
                LoadRefused::decision(refused("identity.store.admission_result", e))
            })?;
            own_decision(si.admission_result().to_vec(), &v, served.is_some(), now_ms)
                .map_err(|e| LoadRefused::decision(refused("identity.store.admission_result", e)))?
        };
        // WP-D3-17 L2b (the XO's HIGH 2): the product feed's voter keys are the verified bundle's feed-sign members (SEAM-13
        // §3.3 item 8, r11: each answer under its member's own feed-signing key), never configuration
        let feed_keys = FeedKeys {
            members: bundle
                .member_keys(Capability::FeedSign)
                .iter()
                .map(|k| (k.member_id, k.public_key.to_vec()))
                .collect(),
            source: "trust bundle feed-sign",
            same_cluster: true,
        };
        let ident = Self {
            anchors,
            service_anchors: ServiceAnchors(live(Plane::Svc)),
            meta_anchors: MetaAnchors(live(Plane::Meta)),
            keystore: Arc::new(keystore),
            peers,
            bundle_generation: bundle.generation(),
            clock,
            clock_label,
            held: Arc::new(HeldDecision::new(own)),
            node_id: *si.node_id().as_bytes(),
            feed: None,
            feed_keys,
            feed_unconfigured: false,
            chain,
        };
        Ok((ident, si))
    }

    /// WP-D3-17 L2b, the SEAM-19 key owner's condition (b) (absence is explicit): with `[identity.feed]` the feed starts
    /// ([`Identity::start_feed`], on `now_ms`); without it, a `dev-*` trust domain starts with the advisory
    /// `revocation_feed_unconfigured`, and any other domain is refused (exit 78). The domain is this identity's own, the
    /// verified trust bundle's (or the bed's signers file's, always `dev-*`), never a configuration value.
    ///
    /// # Errors
    /// No feed in a production trust domain, or [`Identity::start_feed`]'s refusal.
    pub(crate) fn configure_feed(
        &mut self,
        cfg: Option<&FeedConfig>,
        now_ms: fn() -> u64,
    ) -> Result<(), IdentityRefused> {
        match cfg {
            Some(c) => self.start_feed(c, now_ms),
            // SEAM-13 INV-ID-10: the dev/prod decision is the admitted identity's trust domain (SEAM-13 binding)
            None if names::is_dev_trust_domain(&self.peers.trust_domain) => {
                tracing::warn!(
                    advisory = AdvisoryCode::RevocationFeedUnconfigured.as_str(),
                    trust_domain = %self.peers.trust_domain,
                    "no [identity.feed] in a dev-* trust domain: storage starts and consults no revocation feed"
                );
                self.feed_unconfigured = true;
                Ok(())
            }
            None => Err(refused(
                "identity.feed",
                format!(
                    "required in production trust domain {} (a node without the revocation feed would never see a \
                     revocation)",
                    self.peers.trust_domain
                ),
            )),
        }
    }

    /// S4.17 (a1): starts the revocation feed client (`nv_stx_identity::revocation::client`) with storage's own `svc`
    /// leaf and key and the trust bundle's anchors for each verifier's leaf. Its first snapshot is the SEAM-13 §3.3
    /// item 8 restart read over `identity.feed.voters` (XO rulings D1-D3 of 9 Nov 2026): each voter is read at its own
    /// address under a server check naming its node, and under its own feed-signing key ([`FeedKeys`]: the bed's signers
    /// file, or the product bundle's feed-sign members). The voters must name exactly those members, so n is the
    /// bundle's. From then on [`verify_lb`] refuses a revoked lb decision at HELLO and [`ExecAdmission::check`] on every
    /// Dispatch of a Ready session (and [`ExecAdmission::check_peer`] on every META call and `BindRelayPool`). WP-D3-17
    /// L2b (operator ruling q122): a stale feed, the restart read not complete included, refuses nothing; it is the
    /// watch's alert (WARN, advisory `revocation_feed_stale` in `STATUS=`, the age gauge). Time is `now_ms`: the bed's
    /// [`bed_feed_clock`] (no SEAM-06 trusted time on a bed), or the product's synchronised kernel clock's upper bound.
    pub(crate) fn start_feed(
        &mut self,
        cfg: &FeedConfig,
        now_ms: fn() -> u64,
    ) -> Result<(), IdentityRefused> {
        let keys = &self.feed_keys.members;
        // the agent's rule: a product feed is the verified bundle's cluster's
        if self.feed_keys.same_cluster && cfg.cluster_id != self.peers.cluster_id {
            return Err(refused(
                "identity.feed.cluster_id",
                "is not the trust bundle's cluster",
            ));
        }
        // SEAM-13 INV-ID-10: (r11) the voters are every member of the bundle (the signers file on a bed), each once
        if cfg.voters.len() != keys.len()
            || keys
                .iter()
                .any(|(id, _)| !cfg.voters.iter().any(|v| v.member_id == *id))
        {
            return Err(refused(
                "identity.feed.voters",
                format!(
                    "must name each {} member exactly once",
                    self.feed_keys.source
                ),
            ));
        }
        let mut voters = Vec::with_capacity(cfg.voters.len());
        for v in &cfg.voters {
            let (_, point) = keys
                .iter()
                .find(|(id, _)| *id == v.member_id)
                .ok_or_else(|| {
                    refused(
                        "identity.feed.voters",
                        format!("a member the {} keys lack", self.feed_keys.source),
                    )
                })?;
            let store: Arc<dyn ServiceKeyStore + Send + Sync> = Arc::clone(&self.keystore) as _;
            let tls = client::svc_leaf_client_config(
                store,
                KEY_NAME,
                &self.chain,
                self.anchors.clone(),
                &self.peers.trust_domain,
                v.node,
            )
            .map_err(|e| refused("identity.feed", e))?;
            voters.push(FeedVoter {
                member_id: v.member_id,
                node: v.node,
                addr: v.addr,
                public_key: point.clone(),
                tls,
            });
        }
        // WP-D3-17 L2b: with the stale alert (q122)
        let client = FeedClient::spawn_alerting(FeedClientConfig {
            voters,
            trust_domain: self.peers.trust_domain.clone(),
            cluster_id: cfg.cluster_id,
            // the bed's is BED_TRUST_BUNDLE_GENERATION; a product identity's, its verified bundle's
            bundle_generation: self.bundle_generation,
            max_staleness_ms: cfg.max_staleness_ms,
            max_skew_ms: cfg.max_skew_ms,
            now_ms,
        })
        .map_err(|e| refused("identity.feed", e))?;
        tracing::info!(
            voters = cfg.voters.len(),
            max_staleness_ms = cfg.max_staleness_ms,
            clock = self.clock_label,
            "storage revocation feed client started"
        );
        let feed = RunningFeed {
            client,
            max_staleness_ms: cfg.max_staleness_ms,
            lifetime_short: AtomicBool::new(false),
        };
        // the SEAM-19 key owner's condition 3: the own decision held at start
        let own = self.held.current();
        feed.check_lifetime(own.issued_at_ms, own.not_after_ms);
        self.feed = Some(Arc::new(feed));
        Ok(())
    }

    /// WP-D3-17 L2b: what the revocation feed adds to readiness, for the advisories in `STATUS=` ([`feed_status`]).
    pub(crate) fn feed_state(&self) -> FeedState {
        FeedState {
            feed: self.feed.clone(),
            unconfigured: self.feed_unconfigured,
        }
    }

    /// The running feed client, for a product test's revocation hook (`FeedClient::test_enforce`).
    #[cfg(all(test, not(feature = "bed-file-identity")))]
    pub(crate) fn feed_client(&self) -> Option<&FeedClient> {
        self.feed.as_deref().map(|f| &f.client)
    }

    /// Storage's own admission probe ([`OwnAdmission`]) over the decision loaded here and, when it runs, the feed;
    /// build it after [`Self::start_feed`].
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn own_admission(&self) -> OwnAdmission {
        OwnAdmission {
            held: Arc::clone(&self.held),
            peers: self.peers.clone(),
            clock: self.clock,
            clock_label: self.clock_label,
            presented_spki_sha256: self.own_spki_sha256(),
            feed: self.feed.clone(),
        }
    }

    /// SHA-256 of storage's own leaf SPKI (the key every own decision binds, key 33).
    fn own_spki_sha256(&self) -> Option<[u8; 32]> {
        self.chain
            .first()
            .and_then(|leaf| peer_binding::leaf_spki_sha256(leaf))
    }

    /// WP-D3-17 L2: the current own decision ([`HeldDecision`]), shared with every session (read by the product start
    /// tests and, S4.18 F1, by storage's backup development switch).
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn held(&self) -> &Arc<HeldDecision> {
        &self.held
    }

    /// WP-D3-17 L2: `bytes`, served by the agent, as storage's next own decision at `now_ms`, checked in full before it
    /// may replace the current one: the identity's peer trust (the bundle's admission-sign members or the bed's
    /// signers, its trust domain and cluster, production outside `dev-*`, and the running feed when one is
    /// configured), bound to storage's own leaf, role `Storage`, this node, and the TTL cap.
    ///
    /// # Errors
    /// The reason (never the bytes).
    pub(crate) fn check_own(&self, bytes: &[u8], now_ms: u64) -> Result<OwnDecision, &'static str> {
        // SEAM-13 INV-ID-08: bound to the key of storage's own leaf, under the same trust as at start
        let v = self
            .verify_service_decision(bytes, self.own_spki_sha256(), now_ms)
            .map_err(IdCode::as_str)?;
        // SEAM-13 INV-ID-44: never another node's decision
        if v.decision.common.node_id != self.node_id {
            return Err("names another node");
        }
        own_decision(bytes.to_vec(), &v, true, now_ms)
    }

    /// WP-D3-17 L2: replaces the current own decision with the agent-served `bytes` when [`Identity::check_own`] passes
    /// on the identity's clock; otherwise the current one stays (it expires on its own) and the refusal is logged at
    /// warn. Gives the generation held afterwards and whether it changed.
    pub(crate) fn accept_served(&self, bytes: &[u8]) -> Result<u64, &'static str> {
        let (now_ms, _) = (self.clock)();
        match self.check_own(bytes, now_ms) {
            Ok(d) => {
                let generation = d.generation;
                let not_after_ms = d.not_after_ms;
                // the SEAM-19 key owner's condition 3, on every refresh
                if let Some(f) = &self.feed {
                    f.check_lifetime(d.issued_at_ms, not_after_ms);
                }
                self.held.swap(d);
                tracing::info!(
                    generation,
                    not_after_ms,
                    clock = self.clock_label,
                    "service admission: storage holds the agent's refreshed decision"
                );
                Ok(generation)
            }
            Err(reason) => {
                let current = self.held.current();
                // SEAM-13 INV-ID-09: a refused refresh never replaces or extends the current decision
                tracing::warn!(
                    reason,
                    generation = current.generation,
                    not_after_ms = current.not_after_ms,
                    "service admission: the agent's decision fails storage's check; the current one is kept"
                );
                Err(reason)
            }
        }
    }

    /// D9-4: storage as the exec worker: its service (issuer and admission, from its verified decision) and the
    /// SEAM-14 holder digest over keys 7, 30 and 33. `None` when an ID is all zero.
    #[cfg(feature = "data-path")]
    pub(crate) fn exec_service(
        &self,
    ) -> Option<(nv_stx_kernel::authority::LocalService, [u8; 16])> {
        self.local_of(&self.held.current())
    }

    /// WP-D3-17 L2: storage as the exec worker under decision `d` (the one a session's HELLO_ACK presented), so a
    /// capability the lb binds to that HELLO_ACK's `admission_ref` is current on that session after a refresh.
    #[cfg(feature = "data-path")]
    fn local_of(
        &self,
        d: &OwnDecision,
    ) -> Option<(nv_stx_kernel::authority::LocalService, [u8; 16])> {
        let admission = nv_stx_types::context::AdmissionRef {
            admission: nv_stx_types::id::AdmissionId::from_bytes(d.admission_id).ok()?,
            generation: nv_stx_types::generation::AdmissionGeneration::new(d.generation)?,
            service: ServiceInstanceRef {
                node: NodeId::from_bytes(self.node_id).ok()?,
                role: ServiceRole::Storage,
            },
        };
        crate::exec::serve::local_service(
            self.node_id,
            admission,
            d.device_admission,
            &d.service_key_spki_sha256,
        )
    }

    /// S4.6: the cluster of the admitted signers file, the cluster a writer-lock token is bound to; `None` for an
    /// all-zero cluster id.
    #[cfg(feature = "data-path")]
    pub(crate) fn cluster(&self) -> Option<nv_stx_types::id::ClusterId> {
        nv_stx_types::id::ClusterId::from_bytes(self.peers.cluster_id).ok()
    }

    /// WP-D0-11 (e) slice 2c-2: the T1 audit sealer's signing key (SEAM-13 §3.19.2 `audit-seal`): storage's own `svc`
    /// leaf key and leaf, the registered T1 sealer role (SEAM-18 §3.8 Signers). `None` without a leaf.
    #[cfg(feature = "data-path")]
    pub(crate) fn audit_seal_key(&self) -> Option<crate::exec::audit_sealer::SealSigner> {
        crate::exec::audit_sealer::SealSigner::new(
            Arc::clone(&self.keystore),
            KEY_NAME,
            self.chain.first()?.clone(),
            self.held.current().service_key_spki_sha256,
        )
    }

    /// S4.18 T2-1c-2: the checkpoint seal's signer (nv-stx7's SEAM-13 ruling, OD-BAK-04 (a)): storage's own `svc` leaf
    /// key, with the chain `[leaf, svc-issuing CA]`. `None` without both certificates: no fallback key exists.
    #[cfg(feature = "data-path")]
    pub(crate) fn backup_seal_key(&self) -> Option<crate::recovery_methods::seal::BackupSealer> {
        crate::recovery_methods::seal::BackupSealer::new(
            Arc::clone(&self.keystore),
            KEY_NAME,
            &self.chain,
            self.node_id,
            self.held.current().service_key_spki_sha256,
        )
    }

    /// WP-M0-20 task 4c: what storage's data-KMS client presents (SEAM-15 §3.12): its own `svc` chain (DER, leaf
    /// first; the leaf it presents to peers), a TLS signer over its own role key store, and its own signed admission
    /// result with that verified decision's mode and development epoch for the `HELLO`. The private key never leaves
    /// the store (SEAM-13 INV-ID-14).
    ///
    /// # Errors
    /// The store's refusal to read the key's public half.
    #[cfg(feature = "data-path")]
    pub(crate) fn kms_client(&self) -> Result<KmsClientIdentity, IdentityRefused> {
        let signer =
            nv_stx_identity::tls::mgmt::KeyStoreTlsKey::new(Arc::clone(&self.keystore), KEY_NAME)
                .map_err(|e| refused("kms: the service key", e))?;
        // WP-D3-17 L2: the current own decision, its bytes, mode and epoch from one snapshot
        let own = self.held.current();
        Ok(KmsClientIdentity {
            chain: self.chain.clone(),
            signer,
            admission_result: own.bytes.clone(),
            mode: own.decision_mode,
            development_epoch: own.development_epoch,
        })
    }

    /// (S4.14) The `KmsAdminAssertion` minter over storage's own `svc` leaf key and chain (SEAM-13 §3.19.1
    /// `authz-assertion`, cluster authority) and its data-KMS client `keys`; `None` without a KMS client or without a
    /// leaf and its issuing CA in the chain.
    #[cfg(feature = "data-path")]
    pub(crate) fn kms_assertion_minter(
        &self,
        keys: nv_stx_kms_client::KeyProviderHandle,
    ) -> Option<crate::scc_session::kms_assertion::ProductMinter> {
        crate::scc_session::kms_assertion::ProductMinter::new(
            Arc::clone(&self.keystore),
            KEY_NAME,
            &self.chain,
            keys,
        )
    }

    /// Storage's service certificate chain (DER, leaf first), as presented in HELLO_ACK.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn service_chain(&self) -> &[Vec<u8>] {
        &self.chain
    }

    /// The service-plane CA certificates.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn service_anchors(&self) -> &ServiceAnchors {
        &self.service_anchors
    }

    /// The meta-plane CA certificates.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn meta_anchors(&self) -> &MetaAnchors {
        &self.meta_anchors
    }

    /// The clock every validity check of this identity reads (S4.18 F1: the backup development switch's expiry check).
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn clock(&self) -> Clock {
        self.clock
    }

    /// Storage's own node, from its verified admission decision (the pool rows it may open name this node).
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    pub(crate) fn node_id(&self) -> [u8; 16] {
        self.node_id
    }

    /// A service decision (`admission_result`) under this identity's peer trust at `now_ms`, bound to the leaf whose SPKI
    /// digest is `presented_spki_sha256`: the members' signature, trust domain, cluster, audience, validity, production
    /// outside `dev-*`, and, with a feed, not revoked while the feed is fresh on the same reading.
    fn verify_service_decision(
        &self,
        admission_result: &[u8],
        presented_spki_sha256: Option<[u8; 32]>,
        now_ms: u64,
    ) -> Result<VerifiedDecision, IdCode> {
        let keys = self.peers.member_keys();
        let never = |_: &[u8; 16], _: u64| false;
        let ctx = VerifyContext {
            trust_domain: &self.peers.trust_domain,
            cluster_id: self.peers.cluster_id,
            audience: PEER_AUDIENCE,
            expected_kind: DecisionKind::Service,
            now_ms,
            member_keys: &keys,
            // SEAM-13 INV-ID-17: outside a dev-* domain a development decision is refused (the bed's is always dev-*)
            require_production: self.peers.require_production,
            // SEAM-13 INV-ID-56: no per-decision callback; with `[identity.feed]` the feed's entries apply below
            // (S4.17 (a1))
            is_revoked: &never,
            presented_spki_sha256,
        };
        match &self.feed {
            None => verify_decision(admission_result, &ctx).map_err(|e| e.code()),
            // S4.17 (a1), WP-D3-17 L2b: with a feed, the decision is also checked against every entry it applied
            // (ID_ADMISSION_REVOKED), whatever its age: a stale feed is an alert (the watch's WARN, readiness reason
            // and gauge), never a refusal; a session already Ready is held to the same entries per Dispatch
            // (`ExecAdmission::check`)
            Some(f) => f
                .client
                .with_view(|view| verify_with_feed(view, admission_result, &ctx))
                .map_err(|e| e.code()),
        }
    }

    /// The HELLO `admission_ref` naming decision `d` (one snapshot with the bytes it is sent beside).
    fn admission_ref(&self, d: &OwnDecision) -> proto::AdmissionRef {
        proto::AdmissionRef {
            admission_id: d.admission_id.to_vec(),
            generation: d.generation,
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
    /// The peer runs as another uid (the bed), or not as the `nvstx-lb` account (a product build).
    OtherUid,
    /// A product build: the peer's uid is the overflow uid, an unmapped account that names no one.
    UnmappedPeer,
    /// A product build: the peer runs as storage's own uid (SEAM-09 OD-TR-05: lb and storage are distinct accounts),
    /// even if the account lookup named that uid.
    OwnUid,
    /// The peer's pid does not convert to `u32`.
    BadPid,
}

/// Whose `SO_PEERCRED` uid an nvrpc/1 peer must run as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PeerRule {
    /// The bed's deviation (XO D-R3): the peer runs as storage's own, mapped uid. Only a `bed-file-identity` build has
    /// it.
    #[cfg(feature = "bed-file-identity")]
    SameUid,
    /// A product build (S1.23 P3b; SEAM-09 OD-TR-05 "distinct service uids", the lb's mirror rule): the peer runs as the
    /// SEAM-19 `nvstx-lb` account's uid ([`LB_ACCOUNT`], read once at start), and never as storage's own.
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(dead_code, reason = "a bed build never starts a product acceptor")
    )]
    Account {
        /// The `nvstx-lb` account's uid.
        lb: u32,
    },
}

/// The SEAM-19 §3.3 service account a product storage's nvrpc/1 peer runs as.
pub(crate) const LB_ACCOUNT: &str = "nvstx-lb";

/// The `SO_PEERCRED` rule `rule`, judged with `own` (this process's view, never chosen by a caller outside storage):
/// the bed's same-uid rule by SEAM-13's one owner rule ([`proc_ids::owner_rule`]) with the peer's uid as the owner, or
/// the product's account rule by its allow-list form ([`proc_ids::peer_uid_allowed`]) plus the distinct-uid check.
/// Returns the peer's pid as `u32`.
pub(crate) fn admit_peer(
    own: ProcessIds,
    peer: PeerCred,
    rule: PeerRule,
) -> Result<u32, PeerRefusal> {
    match rule {
        #[cfg(feature = "bed-file-identity")]
        PeerRule::SameUid => {
            // SEAM-09 OD-TR-05: bed-only deviation (XO D-R3): the bed runs lb and storage as one uid
            // SEAM-13 INV-ID-58: the one owner rule, the unmapped refusal first; any refusal closes the connection
            match proc_ids::owner_rule(peer.uid, own) {
                Ok(()) => {}
                Err(OwnerRefusal::NotOwner) => return Err(PeerRefusal::OtherUid),
                Err(_) => return Err(PeerRefusal::Unmapped),
            }
        }
        PeerRule::Account { lb } => {
            // SEAM-13 INV-ID-58: the allow-list rule, the unmapped view first, then an unmapped peer, then the list
            match proc_ids::peer_uid_allowed(peer.uid, &[lb], own) {
                Ok(()) => {}
                Err(proc_ids::PeerRefusal::Unmapped) => return Err(PeerRefusal::Unmapped),
                Err(proc_ids::PeerRefusal::UnmappedPeer) => return Err(PeerRefusal::UnmappedPeer),
                Err(_) => return Err(PeerRefusal::OtherUid),
            }
            // SEAM-09 OD-TR-05: distinct service uids; storage's own uid is never the lb's, whatever the lookup said
            if peer.uid == own.euid {
                return Err(PeerRefusal::OwnUid);
            }
        }
    }
    u32::try_from(peer.pid).map_err(|_| PeerRefusal::BadPid)
}

/// Why a META host gave no answer (CP-019's `ServeMetaError`, mirrored so that this module names no provider type).
#[derive(Debug)]
#[cfg_attr(
    not(feature = "data-path"),
    allow(
        dead_code,
        reason = "only the bed-config-source META host constructs one"
    )
)]
pub(crate) enum MetaFailure {
    /// Not a C2 method: SEAM-08 `METHOD_UNSUPPORTED` (8).
    MethodUnsupported,
    /// The operation refused (or its bound ran out) with this SEAM-20 error.
    Failed(NvStxError),
}

/// The C2 META server a session hands one validated META request to (Q8). Only a `bed-config-source` build with a bed
/// metadata source makes one (`crate::meta_host`); every other build has none, so META is refused (8) and bit 15 is
/// never offered.
pub(crate) trait MetaServe: Send + Sync {
    /// Serves one META `method` with its SEAM-03 `body` for the verified lb `peer`, blocking the calling session
    /// thread for at most `budget` (the envelope's relative budget, SEAM-08 INV-RPC-27), capped by the host's own bound.
    /// The answer holds a scoped signing key for method 4: the caller wipes every copy.
    fn serve_meta(
        &self,
        peer: &ServiceInstanceRef,
        method: u16,
        body: &[u8],
        budget: Duration,
    ) -> Result<Zeroizing<Vec<u8>>, MetaFailure>;

    /// Serves like [`MetaServe::serve_meta`] without holding the session thread: `done` gets the outcome on whichever
    /// thread finishes the call, so one session's calls run concurrently. The default serves in place.
    fn spawn_meta(
        self: Arc<Self>,
        peer: ServiceInstanceRef,
        method: u16,
        body: Zeroizing<Vec<u8>>,
        budget: Duration,
        done: MetaDone,
    ) {
        done(self.serve_meta(&peer, method, &body, budget));
    }

    /// (S4.20 slice 1) True when the host serves `AppendMeterCheckpoint` (meter ports wired): only then is META bit 14
    /// offered. The default, and every product host, serves none.
    fn serves_meter(&self) -> bool {
        false
    }
}

/// Where a [`MetaServe::spawn_meta`] call's outcome goes.
pub(crate) type MetaDone = Box<dyn FnOnce(Result<Zeroizing<Vec<u8>>, MetaFailure>) + Send>;

/// What every session of this process shares.
pub(crate) struct ProcessCtx {
    /// Q8: the META host, when this build and config have one.
    meta: Option<Arc<dyn MetaServe>>,
    ident: Identity,
    socket_path: Vec<u8>,
    /// This process's view of uids ([`uids`]), read once at start: `ids.euid` is the uid `SO_PEERCRED` reports to the
    /// lb, and [`admit_peer`] judges each peer against the whole view.
    ids: ProcessIds,
    /// Whose uid a peer must run as ([`admit_peer`]).
    rule: PeerRule,
    gid: u32,
    pid: u32,
    instance_id: [u8; 16],
    instance_generation: u64,
    topology: TopologyValues,
    epoch: AtomicU64,
    /// The sessions holding a [`SessionSlot`].
    active: Arc<AtomicUsize>,
    /// S5.6-3a-R1: the per-role session budgets (lb pool, C4 peer budget), charged at HELLO; their sum is the
    /// accept-level cap [`SessionSlot::claim`] holds `active` to.
    budget: Arc<session_budget::SessionBudget>,
    /// D9-4 PILOT: the exec server, when this build and config have one.
    #[cfg(feature = "data-path")]
    exec: Option<Arc<dyn ExecServe>>,
    /// WP-D3-17 L2: the agent's `agent.svcadmit.local` socket the decision refresh polls; `None`: no refresh.
    agent: Option<std::path::PathBuf>,
    /// S4.32 S4: the admitted storage peers and this node's C4 target ([`storage_peer`]); `None` (every product start
    /// in this slice): a Storage-role HELLO is refused as before.
    #[cfg(feature = "data-path")]
    storage_peers: Option<Arc<storage_peer::StoragePeers>>,
    /// The `storage.rpc` sessions' SEAM-08 §3.25 tunables: the defaults in every product start (a C4 coordinator's
    /// idle bound, `peer_dial::c4_idle_redial_ms`, is derived from them); a test may shorten the liveness.
    session_config: SessionConfig,
}

/// One of the accept-level session slots ([`session_budget::SessionBudget::accept_cap`]: the lb pool plus the C4 peer
/// budget). It is released on drop, so a session thread that unwinds from a panic, or a thread that never starts, still
/// gives its slot back.
struct SessionSlot(Arc<AtomicUsize>);

impl SessionSlot {
    /// Takes a slot, or `None` when all `cap` are held (the count is left unchanged).
    fn claim(active: &Arc<AtomicUsize>, cap: usize) -> Option<Self> {
        if active.fetch_add(1, Ordering::AcqRel) >= cap {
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
    /// The context of the acceptor on `socket_path` (the exact bound path the lb dials), with the META host `meta` if
    /// this build and config have one, admitting peers by `rule`.
    pub(crate) fn new(
        ident: Identity,
        socket_path: &Path,
        topology: TopologyValues,
        meta: Option<Arc<dyn MetaServe>>,
        rule: PeerRule,
    ) -> Result<Self, IdentityRefused> {
        let mut instance_id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut instance_id)
            .map_err(|_| refused("instance id", "system CSPRNG failed"))?;
        // InstanceId::from_bytes (SEAM-02) refuses all-zero; one fixed bit keeps the random id non-zero
        instance_id[0] |= 1;
        let pid = u32::try_from(rustix::process::getpid().as_raw_nonzero().get())
            .map_err(|_| refused("pid", "out of range"))?;
        let ids = uids()?;
        Ok(Self {
            meta,
            ident,
            socket_path: socket_path.as_os_str().as_bytes().to_vec(),
            // SO_PEERCRED reports these to the lb: the effective ids and the pid at listen()
            ids,
            rule,
            gid: rustix::process::getegid().as_raw(),
            pid,
            instance_id,
            instance_generation: 1,
            topology,
            epoch: AtomicU64::new(1),
            active: Arc::new(AtomicUsize::new(0)),
            // S5.6-3a-R1: no admitted storage peers until `with_storage_peers` names them, so no C4 budget
            budget: Arc::new(session_budget::SessionBudget::new(max_sessions(), 0)),
            #[cfg(feature = "data-path")]
            exec: None,
            agent: None,
            #[cfg(feature = "data-path")]
            storage_peers: None,
            session_config: SessionConfig::default(),
        })
    }

    /// S4.32 S4: admits the storage peers of `peers` to C4 sessions on the mTLS listener, served by its target.
    #[cfg(feature = "data-path")]
    #[cfg_attr(
        not(test),
        allow(
            dead_code,
            reason = "S4.32 S4: S5 wires the product start's storage peers"
        )
    )]
    pub(crate) fn with_storage_peers(mut self, peers: Arc<storage_peer::StoragePeers>) -> Self {
        // S5.6-3a-R1: the C4 peer budget is 2 per admitted storage peer, at most 16; the lb pool is unchanged
        self.budget = Arc::new(session_budget::SessionBudget::new(
            self.budget.lb_max(),
            peers.admitted_count(),
        ));
        self.storage_peers = Some(peers);
        self
    }

    /// The `storage.rpc` sessions run `config` (a test's short PING interval, so an idle session's liveness close is
    /// seen in well under a second).
    #[cfg(test)]
    pub(crate) fn with_session_config(mut self, config: SessionConfig) -> Self {
        self.session_config = config;
        self
    }

    /// WP-D3-17 L2: the acceptor's decision refresh polls the agent on `socket` (`agent.svcadmit.local`).
    pub(crate) fn with_agent(mut self, socket: std::path::PathBuf) -> Self {
        self.agent = Some(socket);
        self
    }

    /// D9-4 PILOT: serves EXEC requests through `exec`.
    #[cfg(feature = "data-path")]
    pub(crate) fn with_exec(mut self, exec: Arc<dyn ExecServe>) -> Self {
        self.exec = Some(exec);
        self
    }

    /// D9-4 (bed-config-source): this process is the instance the bed's `holders[]` row names for its node, so a
    /// `Dispatch` routed to ResolveRead's candidate passes exec check (a).
    #[cfg(feature = "data-path")]
    pub(crate) fn with_instance(mut self, instance: nv_stx_types::topology::InstanceRef) -> Self {
        self.instance_id = *instance.id.as_bytes();
        self.instance_generation = instance.generation.get();
        self
    }
}

/// The accept thread and its sessions.
pub(crate) struct Acceptor {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// WP-D3-17 L2: the decision refresh ([`refresh_loop`]), when the context names the agent's socket.
    refresh: Option<std::thread::JoinHandle<()>>,
}

impl Acceptor {
    /// Starts accepting on `listener` (non-blocking, so the thread can watch `stop`), and, when `ctx` names the agent's
    /// socket ([`ProcessCtx::with_agent`]), the decision refresh beside it.
    pub(crate) fn spawn(
        listener: Arc<SeqpacketListener>,
        ctx: Arc<ProcessCtx>,
    ) -> Result<Self, std::io::Error> {
        rustix::io::ioctl_fionbio(listener.as_fd(), true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let refresh = match ctx.agent.clone() {
            None => None,
            Some(socket) => {
                let (ctx, flag) = (Arc::clone(&ctx), Arc::clone(&stop));
                Some(
                    std::thread::Builder::new()
                        .name("storage-admission".into())
                        .spawn(move || refresh_loop(&ctx.ident, socket, &flag))?,
                )
            }
        };
        let flag = Arc::clone(&stop);
        let thread = std::thread::Builder::new()
            .name("storage-rpc-accept".into())
            .spawn(move || accept_loop(&listener, &ctx, &flag))?;
        Ok(Self {
            stop,
            thread: Some(thread),
            refresh,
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
        if let Some(t) = self.refresh.take() {
            let _ = t.join();
        }
    }
}

/// How long the refresh waits before its next poll for `d`: `svcadmit::poll_interval_ms` of its lifetime (min(lifetime/6,
/// 60 s), jittered down to half), so a decision loaded from a provisioned file still meets an agent that comes up later
/// within a minute.
pub(crate) fn refresh_wait_ms(d: &OwnDecision) -> u64 {
    nv_stx_identity::svcadmit::poll_interval_ms(d.issued_at_ms, d.not_after_ms)
}

/// WP-D3-17 L2: one poll of the agent on `fetcher` for `ident`: an answer that passes [`Identity::check_own`] replaces
/// the current decision; any other answer keeps it (it expires on its own, never extended). Gives the fetch's outcome.
pub(crate) fn refresh_once(
    ident: &Identity,
    fetcher: &crate::svcadmit_client::Fetcher,
) -> crate::svcadmit_client::Fetched {
    use crate::svcadmit_client::Fetched;
    let fetched = fetcher.fetch(&|m| ident.keystore.sign(KEY_NAME, m).ok());
    match &fetched {
        // the same bytes again: nothing to re-verify
        Fetched::Decision(b) if *b == ident.held.current().bytes => {}
        Fetched::Decision(b) => {
            let _ = ident.accept_served(b);
        }
        Fetched::NoAgent => {
            tracing::debug!(
                "service admission: no agent answers; storage keeps its current decision"
            );
        }
        Fetched::Refused(code) => {
            // SEAM-13 INV-ID-11: a refused or revoked delivery leaves the current decision to expire on its own
            tracing::warn!(
                code = code.as_str(),
                not_after_ms = ident.held.not_after_ms(),
                "service admission: the agent served no decision; storage's current one expires on its own"
            );
        }
        Fetched::Failed(reason) => {
            tracing::warn!(
                reason,
                "service admission: the exchange with the agent failed; storage keeps its current decision"
            );
        }
    }
    fetched
}

/// WP-D3-17 L2: polls the agent on `socket` every [`refresh_wait_ms`] of the current decision until `stop`
/// ([`refresh_once`]). Storage never returns to its provisioned file once the agent served a decision: the file is
/// read only at start.
fn refresh_loop(ident: &Identity, socket: std::path::PathBuf, stop: &AtomicBool) {
    let Some(spki) = ident
        .chain
        .first()
        .and_then(|leaf| peer_binding::leaf_spki(leaf))
    else {
        tracing::warn!("service admission: storage's leaf does not parse; no decision refresh");
        return;
    };
    let Some(fetcher) = crate::svcadmit_client::Fetcher::new(socket, &spki) else {
        tracing::warn!("service admission: storage's key is not P-256; no decision refresh");
        return;
    };
    loop {
        let wait = Duration::from_millis(refresh_wait_ms(&ident.held.current()));
        let until = Instant::now() + wait;
        while Instant::now() < until {
            if stop.load(Ordering::Relaxed) {
                return;
            }
            std::thread::sleep(until.saturating_duration_since(Instant::now()).min(
                Duration::from_millis(u64::try_from(POLL_SLICE_MS).unwrap_or(200)),
            ));
        }
        if stop.load(Ordering::Relaxed) {
            return;
        }
        refresh_once(ident, &fetcher);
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

/// [`poll_in`] over `sock` and, when given, `wake`: which of the two is readable within `ms`.
fn poll_either(
    sock: BorrowedFd<'_>,
    wake: Option<BorrowedFd<'_>>,
    ms: i64,
) -> Result<(bool, bool), rustix::io::Errno> {
    let Some(wake) = wake else {
        return poll_in(sock, ms).map(|s| (s, false));
    };
    let t = Timespec {
        tv_sec: ms / 1000,
        tv_nsec: (ms % 1000) * 1_000_000,
    };
    let mut fds = [
        PollFd::new(&sock, PollFlags::IN),
        PollFd::new(&wake, PollFlags::IN),
    ];
    match rustix::event::poll(&mut fds, Some(&t)) {
        Ok(0) | Err(rustix::io::Errno::INTR) => Ok((false, false)),
        Ok(_) => {
            let [s, w] = &fds;
            Ok((!s.revents().is_empty(), !w.revents().is_empty()))
        }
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
        // SEAM-08 INV-RPC-16: bounded: at most the lb pool plus the C4 peer budget; a further connection is closed at once
        let Some(slot) = SessionSlot::claim(&ctx.active, ctx.budget.accept_cap()) else {
            drop(sock);
            tracing::warn!(
                limit = ctx.budget.accept_cap(),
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

/// Whether this storage offers SEAM-08 bit 19 `transport.local-relay` (operator q44 R-E): on unless `NVSTX_IPC_RELAY=0`.
fn relay_offered() -> bool {
    std::env::var_os("NVSTX_IPC_RELAY").is_none_or(|v| v != "0")
}

/// (D36 (c), feature bit 20) The most windows of one single-shot PutObject this worker holds before `Accepted`: the
/// HELLO's `max_early_windows`. `NVSTX_STORAGE_EARLY_WINDOWS` (0 to the PUT arm's window credits); 0, unset or
/// unparsable is off, and bit 20 is then not offered. Off by default until its A/B (nv-stx8 C7).
#[cfg(feature = "bed-config-source")]
pub(crate) fn early_windows_cap() -> u32 {
    static CAP: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *CAP.get_or_init(|| {
        let cap = std::env::var("NVSTX_STORAGE_EARLY_WINDOWS")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .map_or(0, |k| k.min(crate::exec::route_put::CREDITS));
        // once per process: an A/B reads which arm offered bit 20 from storage's own log
        tracing::info!(early_windows = cap, "storage: early-window cap");
        cap
    })
}

/// Every build but the bed's (P3b-2 S4, F5: a product build reads no `NVSTX_STORAGE_EARLY_WINDOWS`) offers no early
/// windows, so bit 20 is never offered there (a product exec host's sessions hold none either, `exec::serve::Knobs`).
#[cfg(not(feature = "bed-config-source"))]
pub(crate) fn early_windows_cap() -> u32 {
    0
}

/// Storage's own HELLO offer, fixed in code and never derived from the lb's (plan §3 step 4; nv-stx8's agreement:
/// `CORE_V1` required; `TRANSPORT_LOCAL_OWNED` and `PERMIT_SHA256` supported). Q8: `META_POLICY_STATE` (bit 15) is
/// supported only when this process has a META host (`meta_host`), and is never required.
#[cfg(test)]
fn local_hello(meta_host: bool) -> Option<LocalHello> {
    local_hello_for(meta_host, false, relay_offered())
}

/// [`local_hello`] with bit 19 offered only when `relay` (S5.6-3a: never on a `storage.rpc` TCP session), and (S4.20
/// slice 1) bit 14 only when the META host serves `AppendMeterCheckpoint` (`meter`).
fn local_hello_for(meta_host: bool, meter: bool, relay: bool) -> Option<LocalHello> {
    let mut supported = FeatureSet::EMPTY
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
        // §3.3: the worker collects a continued Complete part list (exec::serve `collect_parts`)
        .with(Feature::EXEC_COMPLETE_CONTINUATION)
        // bit 18: an unsigned PutObject's permit may carry CRC-32C, matched with the combine of the verified window
        // CRCs (exec::put `PutExec::window`)
        .with(Feature::PERMIT_CRC32C)
        // bit 12 (OD-RPC-15 (b)): a Dispatch may reserve its own credit at check e (exec `admit`, `GrantSlot::reserve_inline`)
        .with(Feature::EXEC_RESERVE_INLINE)
        // S4.6 slice 3c: a DELETE whose context names a version removes exactly it (object-io `delete_named`)
        .with(Feature::EXEC_DELETE_VERSION)
        // S4.6 Object Lock slice 2: a lock-enabled CreateBucket (BucketTarget.object_lock_enabled) and bucket ops 8/9
        // (exec::serve `put_lock_config` / `get_lock_config`); with no lock provider bound each is answered 501 here
        .with(Feature::EXEC_OBJECT_LOCK_CONFIG)
        // S4.7 folder ACL slice B: a PutTarget's expected_head is decoded and held by the publication's G3 HeadIs
        // (exec `admit`, object-io `publication`), refused IO_SELECTION_MOVED on a moved head
        .with(Feature::EXEC_PUT_PIN)
        // S3 If-None-Match: PutTarget field 11 and CompleteTarget field 9 are held by the publication's G3
        // IfNoneMatchAny (exec `admit` and `complete`, object-io), refused IO_PRECONDITION_FAILED on a current object
        .with(Feature::EXEC_PUT_IF_NONE_MATCH);
    // SEAM-08 INV-RPC-05: bit 15 is offered only by a storage that serves method 8, and never made required
    if meta_host {
        // S4.6 slice 3b: bit 21 too, since this META host's CP-019 serves ListObjects' versions mode
        // S4.7 task 3: bit 24 too, since its CP-019 holds ResolveRead to a pinned expected_generation
        supported = supported
            .with(Feature::META_POLICY_STATE)
            .with(Feature::META_LIST_VERSIONS)
            .with(Feature::META_RESOLVE_PIN);
        // SEAM-08 INV-RPC-05 OD-RPC-19: (S4.20 slice 1) bit 14 only from a host whose adapter has meter ports, so a
        // product storage (no meter ports) never offers it and an lb never sends it method 7
        if meter {
            supported = supported.with(Feature::META_METER_CHECKPOINT);
        }
    }
    // operator q44 R-E: bit 19 is offered unless NVSTX_IPC_RELAY=0; a session then binds the lb's pool after Ready
    if relay {
        supported = supported.with(Feature::TRANSPORT_LOCAL_RELAY);
    }
    // SEAM-08 INV-RPC-05: (S1.16) bit 11 only from a build whose exec host serves method 4 (exec::reconcile_serve)
    // SEAM-08 INV-RPC-05: (S1.16 G4 PR-2) bit 27 from the same builds: a Complete that requires it is permit-gated
    // (exec::serve, `complete_gated`), and its uncertain ending is reconciled through method 4
    if cfg!(feature = "data-path") {
        supported = supported
            .with(Feature::RECONCILE_FENCE)
            .with(Feature::EXEC_COMPLETE_PERMIT);
    }
    // D36 (c): bit 20 only with a nonzero cap, which the HELLO's max_early_windows names
    if early_windows_cap() > 0 {
        supported = supported.with(Feature::EXEC_EARLY_WINDOWS);
    }
    let required = FeatureSet::EMPTY.with(Feature::CORE_V1);
    Some(LocalHello {
        role: ServiceRole::Storage,
        versions: Versions {
            major_min: 1,
            major_max: 1,
            minor: 0,
        },
        offer: Offer::new(supported, required).ok()?,
        // SEAM-08 INV-RPC-28: the hard cap, so an lb exec session can carry a 10,000-part CompleteMultipartUpload; the
        // §3.3 bound keeps every other frame at 64 KiB (`exec::body_within_bound`, in the machine), and an lb META
        // session offers 64 KiB, so it agrees that
        limits: Limits {
            max_frame_body: HARD_MAX_FRAME_BODY,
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
    /// Q8: the lb's node as its verified admission decision names it: the META peer, never a HELLO field.
    node: NodeId,
    /// D9-4: what the exec arm needs of the verified lb.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    exec: LbExecPeer,
    /// (L2b) The lb's decision's `not_after_ms`, for the per-Dispatch check.
    not_after_ms: u64,
    /// (L2b) The lb's verified decision, for the per-Dispatch revocation check (with a feed).
    decision: nv_stx_identity::decision::AdmissionDecision,
}

/// D9-4: the lb as the exec arm sees it, every field from the HELLO checks 1-4 (SEAM-13 §3.15a).
#[derive(Clone, Debug)]
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
pub(crate) struct LbExecPeer {
    /// Its service instance (node and role `Lb`), as the HELLO `admission_ref` names it and check 4 matched.
    pub(crate) service: nv_stx_types::topology::ServiceInstanceRef,
    /// Its HELLO `admission_ref`, matched against its verified decision (check 4).
    pub(crate) admission: nv_stx_types::context::AdmissionRef,
    /// Its HELLO instance: the only issuer a permit may name.
    pub(crate) instance: proto::InstanceRef,
    /// Key 36 `ServiceScope.namespaces` of its verified decision.
    pub(crate) namespaces: nv_stx_identity::decision::codec::NamespaceScope,
}

/// D9-4 PILOT: the exec server, when this build and config have one (`exec::serve::ExecHost`).
#[cfg(feature = "data-path")]
pub(crate) trait ExecServe: Send + Sync {
    /// One Ready session's exec state, holding the session's keys; `None` when it cannot be built (logged). `own` is
    /// storage as the exec worker under the decision the session's HELLO_ACK presented (WP-D3-17 L2), `None` to run as
    /// the host's start-time service.
    fn open(
        self: Arc<Self>,
        lb: LbExecPeer,
        cap_key: SessionCapKey,
        permit_key: PermitKey,
        instance: ([u8; 16], u64),
        own: Option<(nv_stx_kernel::authority::LocalService, [u8; 16])>,
    ) -> Option<Box<dyn ExecConn>>;

    /// R4: the span sink META calls write their spans to (`exec::spans` "META spans"); none by default.
    fn spans(&self) -> Option<Arc<crate::exec::spans::ExecSpans>> {
        None
    }
}

/// D9-4 PILOT: one session's exec requests, after `validate_envelope`.
#[cfg(feature = "data-path")]
pub(crate) trait ExecConn: Send {
    /// EXEC 1: the terminal answer.
    fn reserve(
        &mut self,
        env: &proto::Envelope,
        r: &nv_stx_rpc::proto::exec::ReserveCredits,
    ) -> proto::ResponseEnvelope;
    /// EXEC 3: runs the execution over `io` and returns its terminal answer.
    fn dispatch(
        &mut self,
        env: &proto::Envelope,
        d: &nv_stx_rpc::proto::exec::Dispatch,
        kind: nv_stx_rpc::exec::TargetKind,
        io: &mut dyn crate::exec::route_put::StreamIo,
    ) -> proto::ResponseEnvelope;
    /// S1.16: EXEC 4 `Reconcile`, the terminal answer. A connection that serves none answers `METHOD_UNSUPPORTED`.
    fn reconcile(
        &mut self,
        _env: &proto::Envelope,
        _r: &nv_stx_rpc::proto::exec::Reconcile,
    ) -> proto::ResponseEnvelope {
        method_unsupported()
    }
    /// After the terminal answer `resp` to `env` was sent (SEAM-18 §3.7: a refusal's S1 record is handed over after
    /// the answer, never before and never waited on). Nothing by default.
    fn answered(&mut self, _env: &proto::Envelope, _resp: &proto::ResponseEnvelope) {}
}

/// SEAM-13 §3.15a checks 1-3 on a peer's credentials, on `ident`'s clock and peer trust (the bed's signers file or the
/// product bundle's admission members): the chain to storage's svc anchors (clientAuth), the decision under the peer
/// trust bound to that leaf (and, with a feed, not revoked while the feed is fresh), and the decision's role `Lb`. Gives
/// the leaf's DER SPKI and the verified decision; first failure wins.
fn verify_lb_credentials(
    ident: &Identity,
    service_cert_chain: &[Vec<u8>],
    admission_result: &[u8],
) -> Result<(Vec<u8>, VerifiedDecision), Refusal> {
    verify_role_credentials(ident, service_cert_chain, admission_result, LB_ROLE)
}

/// [`verify_lb_credentials`] for a peer whose decision must name `want` (S4.32 S4: `Storage` for a C4 peer).
fn verify_role_credentials(
    ident: &Identity,
    service_cert_chain: &[Vec<u8>],
    admission_result: &[u8],
    want: u16,
) -> Result<(Vec<u8>, VerifiedDecision), Refusal> {
    let (now_ms, now) = (ident.clock)();
    let chain: Vec<CertificateDer<'_>> = service_cert_chain
        .iter()
        .map(|c| CertificateDer::from(c.as_slice()))
        .collect();
    // SEAM-13 INV-ID-57: check 1, the lb's chain to storage's own trust bundle, clientAuth (the initiator's usage)
    let leaf = cert::verify_chain_to_bundle(&chain, &ident.anchors, now, KeyUsage::client_auth())
        .map_err(id_refusal)?;
    let spki = peer_binding::leaf_spki(leaf.as_ref())
        .ok_or_else(|| id_refusal(IdCode::CertChainInvalid))?;
    // SEAM-13 INV-ID-57: check 2, the lb's decision, bound to the leaf it presented (KeyHashMismatch otherwise)
    let v = ident
        .verify_service_decision(
            admission_result,
            peer_binding::leaf_spki_sha256(leaf.as_ref()),
            now_ms,
        )
        .map_err(id_refusal)?;
    let role = v
        .decision
        .service
        .as_ref()
        .ok_or_else(|| id_refusal(IdCode::AdmissionMissing))?
        .role;
    // SEAM-13 INV-ID-57: check 3, the decision's role (key 31) is the one wanted (Lb on an lb session), so a Storage key
    // never obtains the lb's permit key and an lb key never opens a C4 peer session
    if role != u64::from(want) {
        return Err(role_mismatch());
    }
    Ok((spki, v))
}

/// SEAM-13 `ID_ROLE_MISMATCH`, the registered code.
fn role_mismatch() -> Refusal {
    // nv-stx-identity's IdCode has no ID_ROLE_MISMATCH variant yet; the registered SEAM-13 code is used directly
    (
        RpcStatus::Failed,
        NvStxError::builder(id::ID_ROLE_MISMATCH).build(),
    )
}

/// SEAM-13 0.23 §3.15a "Symmetric bed checks" 1-4 on the lb's HELLO, first failure wins.
fn verify_lb(vh: &ValidHello, ident: &Identity) -> Result<VerifiedLb, Refusal> {
    verify_lb_with(vh, &vh.service_cert_chain, ident)
}

/// S5.6-3a: over mTLS the lb's TLS leaf must name, in its identity URI (SAN URI 1), the node of its verified decision
/// and, in its admission URI (SAN URI 2), that decision's admission: the expected peer comes from the admitted record,
/// never from configuration or a HELLO field.
fn mtls_names_decision(chain: &[Vec<u8>], lb: &VerifiedLb) -> Result<(), Refusal> {
    let leaf = chain
        .first()
        .ok_or_else(|| id_refusal(IdCode::CertChainInvalid))?;
    let uri = names::svc_uri_of(leaf).map_err(id_refusal)?;
    let admission = names::admission_uri_of(leaf).map_err(id_refusal)?;
    if uri.node() != lb.node
        || uri.role() != ServiceRole::Lb
        || admission.as_bytes() != lb.exec.admission.admission.as_bytes()
    {
        return Err(id_refusal(IdCode::AdmissionMissing));
    }
    Ok(())
}

/// [`verify_lb`] over `chain`: the HELLO's (a Unix session) or the TLS session's (mTLS).
fn verify_lb_with(
    vh: &ValidHello,
    chain: &[Vec<u8>],
    ident: &Identity,
) -> Result<VerifiedLb, Refusal> {
    // SEAM-13 INV-ID-57: check 3's HELLO half, the HELLO role is Lb
    if vh.role != ServiceRole::Lb {
        return Err(role_mismatch());
    }
    let (spki, v) = verify_lb_credentials(ident, chain, &vh.admission_result)?;
    let svc = v
        .decision
        .service
        .as_ref()
        .ok_or_else(|| id_refusal(IdCode::AdmissionMissing))?;
    let c = &v.decision.common;
    let r = &vh.admission_ref;
    // SEAM-13 INV-ID-57: check 4, the HELLO admission_ref names that decision
    if r.admission.as_bytes() != &c.admission_id
        || r.generation.get() != c.generation
        || r.service.node.as_bytes() != &c.node_id
    {
        return Err(id_refusal(IdCode::AdmissionMissing));
    }
    let node = NodeId::from_bytes(c.node_id).map_err(|_| id_refusal(IdCode::AdmissionMissing))?;
    tracing::info!(
        generation = c.generation,
        clock = ident.clock_label,
        "lb admission decision verified"
    );
    Ok(VerifiedLb {
        node,
        exec: LbExecPeer {
            service: r.service,
            admission: *r,
            instance: proto::InstanceRef {
                instance_id: vh.instance.id.as_bytes().to_vec(),
                generation: vh.instance.generation.get(),
            },
            namespaces: svc.scope.namespaces.clone(),
        },
        spki,
        // SEAM-13 INV-ID-57: the initiator endpoint comes from the verified decision, never the unverified HELLO
        endpoint: Endpoint {
            node_id: c.node_id,
            role: LB_ROLE,
            instance_generation: vh.instance.generation.get(),
        },
        not_after_ms: c.not_after_ms,
        decision: v.decision.clone(),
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
    /// A META call the host served concurrently finished ([`MetaInflight`]).
    Wake,
}

/// What a Ready session's receive loop watches, so the session closes on its own, with no request of the peer's.
#[derive(Clone, Copy)]
enum Watch<'a> {
    /// An lb session: the feed's revocation of the lb's or storage's own decision ([`Conn::close_if_revoked`]).
    Lb(&'a ReadyKeys),
    /// (S4.32 S5) A C4 session: the peer's or storage's own revocation or expiry, and the peer leaving the admitted set
    /// ([`storage_peer::PeerWatch`]).
    #[cfg(feature = "data-path")]
    Peer(&'a storage_peer::PeerWatch),
}

/// The two sends [`send_packet`] makes, so a test can stand in a socket the kernel refuses for want of memory.
trait PacketSend {
    fn try_send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<bool, SeqpacketError>;
    fn send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<(), SeqpacketError>;
    /// The socket's `SO_SNDBUF` as the kernel reports it, for the log of a refusal; `None` when unknown.
    fn sndbuf(&self) -> Option<usize> {
        None
    }
}

impl PacketSend for SeqpacketSocket {
    fn try_send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<bool, SeqpacketError> {
        SeqpacketSocket::try_send_vectored(self, parts)
    }
    fn send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<(), SeqpacketError> {
        SeqpacketSocket::send_vectored(self, parts)
    }
    fn sndbuf(&self) -> Option<usize> {
        rustix::net::sockopt::socket_send_buffer_size(self.as_fd()).ok()
    }
}

/// The socket one session runs over (S5.6-3a): the bed's and product's `rpc.sock` packets ([`SeqpacketSocket`], every
/// method exactly the calls the session made before), or a `storage.rpc` TLS stream cut into frames
/// ([`tcp::TlsWire`]). A receive returns one whole frame, header first, or refuses it; a send sends one whole frame.
trait Wire: PacketSend {
    /// Whether a frame can be received within `ms` (a frame already buffered counts at once).
    fn ready(&self, ms: i64) -> Result<bool, rustix::io::Errno>;
    /// [`Wire::ready`] over the socket and, when given, `wake`: which of the two is readable within `ms`.
    fn ready_either(
        &self,
        wake: Option<BorrowedFd<'_>>,
        ms: i64,
    ) -> Result<(bool, bool), rustix::io::Errno>;
    /// One frame into `buf`: its length, or `Truncated` for a frame over `buf` (never cut short).
    fn recv_frame(&self, buf: &mut [u8]) -> Result<usize, SeqpacketError>;
    /// [`Wire::recv_frame`], with the one descriptor the packet carried (operator q44 R-E; a stream carries none).
    fn recv_frame_with_fd(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, Option<std::os::fd::OwnedFd>), SeqpacketError>;
    /// The length of the frame waiting now, nothing consumed; `None` when unknown (the plain receive then reads it).
    fn peek_len(&self) -> Option<usize>;
    /// Ends our half and discards what the peer queued, bounded and non-blocking ([`Conn`]'s drop).
    fn close(&self, scratch: &mut [u8]);
    /// The mTLS connection, for a session over `storage.rpc`.
    fn mtls(&self) -> Option<&tcp::TlsWire> {
        None
    }
}

impl Wire for SeqpacketSocket {
    fn ready(&self, ms: i64) -> Result<bool, rustix::io::Errno> {
        poll_in(self.as_fd(), ms)
    }
    fn ready_either(
        &self,
        wake: Option<BorrowedFd<'_>>,
        ms: i64,
    ) -> Result<(bool, bool), rustix::io::Errno> {
        poll_either(self.as_fd(), wake, ms)
    }
    fn recv_frame(&self, buf: &mut [u8]) -> Result<usize, SeqpacketError> {
        self.recv(buf)
    }
    fn recv_frame_with_fd(
        &self,
        buf: &mut [u8],
    ) -> Result<(usize, Option<std::os::fd::OwnedFd>), SeqpacketError> {
        self.recv_with_fd(buf)
    }
    fn peek_len(&self) -> Option<usize> {
        // MSG_PEEK | MSG_TRUNC: the waiting packet's full length, nothing consumed (one reader per socket)
        let mut none: [u8; 0] = [];
        match rustix::net::recv(
            self.as_fd(),
            &mut none[..],
            rustix::net::RecvFlags::PEEK | rustix::net::RecvFlags::TRUNC,
        ) {
            Ok((_, len)) => Some(len),
            Err(_) => None,
        }
    }
    fn close(&self, scratch: &mut [u8]) {
        let _ = rustix::net::shutdown(self, rustix::net::Shutdown::Write);
        for _ in 0..64 {
            match rustix::net::recv(
                self,
                &mut scratch[..],
                rustix::net::RecvFlags::DONTWAIT | rustix::net::RecvFlags::TRUNC,
            ) {
                Ok((_, full)) if full > 0 => {}
                _ => break,
            }
        }
    }
}

/// `true` for a send the kernel refused for want of memory now (`ENOBUFS`, `ENOMEM`): nothing was sent, and the same
/// packet may go once memory is free again (S6.29 arm B: a large packet's buffer could not be allocated under page-cache
/// fragmentation). Never a lost peer.
fn short_of_memory(e: &SeqpacketError) -> bool {
    matches!(e, SeqpacketError::Io(io) if io.raw_os_error().is_some_and(|n| {
        n == rustix::io::Errno::NOBUFS.raw_os_error() || n == rustix::io::Errno::NOMEM.raw_os_error()
    }))
}

/// Sends one packet: `try_send` first; on a full socket, blocking sends in `SO_SNDTIMEO` slices ([`SEND_TIMEOUT`]) until
/// the packet goes or `idle` has passed since the socket was found full. Returns how long it waited, with the error.
///
/// A send refused for want of memory ([`short_of_memory`]) sent nothing: the same packet goes again after a pause that
/// starts at [`SHORT_FIRST`] and doubles up to [`SHORT_CAP`], for at most [`SHORT_BUDGET`] (or `idle`, if shorter) from
/// the first refusal; past that the send fails with that error, which the stream answers as a retryable overload.
///
/// The session runs on this one thread, so while a send blocks nothing is read: the last packet received from the peer
/// is never later than the send's start, and the idle clock starts there (the lb's rule, "fail only after 60 s with no
/// packet received", never fails sooner). A SEQPACKET send is all or nothing, so a timed-out or interrupted slice sent
/// nothing and the same packet goes again.
///
/// The packet is `parts` joined in order (one `sendmsg`), so a GET window's payload is sent from its own buffer.
fn send_packet<S: PacketSend + ?Sized>(
    sock: &S,
    parts: &[IoSlice<'_>],
    idle: Duration,
) -> Result<Duration, (SeqpacketError, Duration)> {
    let start = Instant::now();
    let mut short = Short::new(idle);
    loop {
        match sock.try_send_vectored(parts) {
            Ok(true) => {
                return Ok(if short.since.is_some() {
                    start.elapsed()
                } else {
                    Duration::ZERO
                });
            }
            Ok(false) => break,
            // a signal interrupted the call: nothing was sent
            Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) if short_of_memory(&e) => {
                if !short.wait(sock, parts, &e) {
                    return Err((e, start.elapsed()));
                }
            }
            Err(e) => return Err((e, start.elapsed())),
        }
    }
    let full = Instant::now();
    loop {
        match sock.send_vectored(parts) {
            Ok(()) => return Ok(full.elapsed()),
            // a signal (a profiler's ptrace stop) interrupted a send blocked on a full socket (nv-stx6's sampled bed:
            // 148 GETs cut after their head)
            Err(SeqpacketError::Io(e)) if e.kind() == std::io::ErrorKind::Interrupted => {}
            // one slice passed with no room: the peer has not read yet
            Err(SeqpacketError::Io(e))
                if e.kind() == std::io::ErrorKind::WouldBlock && full.elapsed() < idle => {}
            Err(e) if short_of_memory(&e) => {
                if !short.wait(sock, parts, &e) {
                    return Err((e, full.elapsed()));
                }
            }
            Err(e) => return Err((e, full.elapsed())),
        }
    }
}

/// The retries of one packet the kernel refused for want of memory ([`send_packet`]).
struct Short {
    /// When the first refusal came.
    since: Option<Instant>,
    /// The next pause.
    pause: Duration,
    /// How long the retries may go on.
    budget: Duration,
}

impl Short {
    fn new(idle: Duration) -> Self {
        Self {
            since: None,
            pause: SHORT_FIRST,
            budget: idle.min(SHORT_BUDGET),
        }
    }

    /// Pauses before the next try and returns `true`, or returns `false` when the budget is spent. The first refusal of
    /// a packet is logged with the packet's size and the socket's `SO_SNDBUF` (the XO's instrumentation of the S6.29 arm
    /// B ENOBUFS: which of the frame size, the send buffer or memory pressure refuses it is not yet known).
    fn wait<S: PacketSend + ?Sized>(
        &mut self,
        sock: &S,
        parts: &[IoSlice<'_>],
        e: &SeqpacketError,
    ) -> bool {
        if self.since.is_none() {
            tracing::warn!(
                bytes = parts.iter().map(|p| p.len()).sum::<usize>(),
                sndbuf = sock.sndbuf(),
                errno = ?match e {
                    SeqpacketError::Io(io) => io.raw_os_error(),
                    _ => None,
                },
                budget_ms = u64::try_from(self.budget.as_millis()).unwrap_or(u64::MAX),
                "storage: a frame send was refused for want of memory; retrying it"
            );
        }
        let since = *self.since.get_or_insert_with(Instant::now);
        let left = self.budget.saturating_sub(since.elapsed());
        if left.is_zero() {
            return false;
        }
        std::thread::sleep(self.pause.min(left));
        self.pause = self.pause.saturating_mul(2).min(SHORT_CAP);
        true
    }
}

/// One connection's session state, over `rpc.sock` or (S5.6-3a) a `storage.rpc` TLS stream ([`Wire`]).
struct Conn<S: Wire = SeqpacketSocket> {
    sock: S,
    session: Session,
    started: Instant,
    buf: Zeroizing<Vec<u8>>,
    /// Since when `recv` has found a packet already waiting on every call (the timer deferred); `None` once it found
    /// none, and after a send that blocked (its packets queued unread, so the window starts again).
    reading_since: std::cell::Cell<Option<Instant>>,
    /// `true` when the last frame send failed for want of memory ([`short_of_memory`]), not for a lost peer: a stream
    /// answers it as a retryable overload.
    send_short: std::cell::Cell<bool>,
    /// The one packet buffer of the GET `WindowPosted` frames ([`Conn::send_window`]), reused for every window and
    /// wiped once, when the connection drops. Every other frame gets its own packet, wiped after its send.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    send_buf: std::cell::RefCell<Zeroizing<Vec<u8>>>,
    /// The largest frame body the kernel takes in one packet on this socket ([`send_cap`]).
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    send_cap: usize,
    /// (operator q44 R-E) The session's bound GET relay pool, once `BindRelayPool` was accepted.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    relay: Option<std::sync::Arc<nv_stx_transport::local_ipc::relay::RelayPool>>,
    /// (R-E read-into-slot) The kernel pool over `relay`'s slots: the session's one slot ledger (SEAM-09 INV-TR-05).
    #[cfg_attr(not(feature = "bed-config-source"), allow(dead_code))]
    relay_slots: Option<nv_stx_kernel::resources::buffers::HostPool>,
    /// (operator q44 R-E) Reads take a passed descriptor: set at Ready when bit 19 was negotiated, cleared at the bind.
    take_fd: bool,
    /// The descriptor the last packet carried, for the `BindRelayPool` it came with; dropped (closed) otherwise.
    passed_fd: Option<std::os::fd::OwnedFd>,
}

/// Raises the socket's send buffer so one packet can carry a hard-cap frame (a GET window at the lb's plan size), and
/// returns the largest frame body the kernel then takes in one packet. An AF_UNIX `SOCK_SEQPACKET` packet is refused
/// above `SO_SNDBUF` − 32 bytes, and the kernel caps `SO_SNDBUF` at twice `net.core.wmem_max`, which storage never
/// changes: on a stock host (212,992) a packet is at most 425,952 bytes, as nv-stx-lb measured (its `send_cap`).
fn send_cap(s: &SeqpacketSocket) -> usize {
    use rustix::net::sockopt::{set_socket_send_buffer_size, socket_send_buffer_size};
    let want = HEADER_LEN.saturating_add(usize::try_from(HARD_MAX_FRAME_BODY).unwrap_or(0));
    // the kernel caps it at wmem_max; what it granted is read back below
    let _ = set_socket_send_buffer_size(s, want.saturating_add(UNIX_PACKET_OVERHEAD));
    socket_send_buffer_size(s)
        .unwrap_or(0)
        .saturating_sub(UNIX_PACKET_OVERHEAD)
        .saturating_sub(HEADER_LEN)
}

/// The bytes of `SO_SNDBUF` an AF_UNIX datagram cannot use (Linux `unix_dgram_sendmsg`; nv-stx-lb's measurement).
const UNIX_PACKET_OVERHEAD: usize = 32;

/// The most bytes a GET `WindowPosted` event adds around its window: the oneof key and length, `seq`, `logical_offset`,
/// `len`, the window's key and length, and `crc32c`, each at its longest varint (41 bytes), rounded up.
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
const WINDOW_EVENT_OVERHEAD: usize = 64;

/// The largest packet, header included, that a GET `WindowPosted` frame is sent in, whatever `SO_SNDBUF` allows.
/// Linux's `unix_dgram_sendmsg` puts at most `MAX_SKB_FRAGS` pages of a packet in page fragments, and the rest in one
/// linear head from a single kmalloc charged to the sender's memory cgroup (`GFP_KERNEL_ACCOUNT`). When that
/// allocation fails, the send fails with ENOBUFS. A 512 KiB window, which a host with a large `wmem_max` allowed,
/// needs a head of about 450 KB, an order-7 page allocation; under page-cache pressure that failed thousands of times
/// a minute on the S6.29 arm B host, 12 November 2026. At this size the head stays near 16 KB (4 KiB pages, 17
/// fragments), well inside a non-costly allocation, and the window, rounded down to a power of two, is 64 KiB.
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
pub(crate) const INLINE_PACKET_SAFE: usize = 81_920;

/// The most window bytes one GET `WindowPosted` frame carries: the session's agreed frame bound (`body_bound`), the
/// socket's packet cap (`send_cap`, a body length) and [`INLINE_PACKET_SAFE`], whichever is lowest, less the event's
/// own fields.
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
fn window_cap_of(body_bound: usize, send_cap: usize) -> usize {
    body_bound
        .min(send_cap)
        .min(INLINE_PACKET_SAFE.saturating_sub(HEADER_LEN))
        .saturating_sub(WINDOW_EVENT_OVERHEAD)
}

thread_local! {
    /// Whether this session thread holds one unit of quiet-placement load (each session runs on its own thread).
    static PLACEMENT_HELD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// This session thread took a REQUEST: one unit of load, once until [`placement_release`].
fn placement_hold() {
    if !PLACEMENT_HELD.with(|h| h.replace(true)) {
        nv_stx_runtime::placement::enter();
    }
}

/// This session thread waits (or its session ends): the unit it held, if any, is given back.
fn placement_release() {
    if PLACEMENT_HELD.with(|h| h.replace(false)) {
        nv_stx_runtime::placement::leave();
    }
}

/// How long `recv` may keep reading waiting packets before it runs the session timer anyway (a chatty peer cannot
/// hold off the drain budget).
const TIMER_DEFER: Duration = Duration::from_secs(1);

impl<S: Wire> Conn<S> {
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

    /// Sends one frame in a packet of its own, wiped right after the send. Every frame but a GET `WindowPosted` goes
    /// this way: HELLO_ACK carries the permit key, and a Response, SESSION_ERROR or other event may carry a token or
    /// a credential (the D9-1b acceptor's zeroized buffers, #576).
    fn send_frame(&self, header: &FrameHeader, body: &[u8]) -> bool {
        let mut packet = Zeroizing::new(Vec::with_capacity(HEADER_LEN.saturating_add(body.len())));
        packet.extend_from_slice(&header.encode());
        packet.extend_from_slice(body);
        self.send_wiped(header, &mut packet)
    }

    /// Sends `packet`, then wipes it, whatever the send's outcome.
    fn send_wiped(&self, header: &FrameHeader, packet: &mut [u8]) -> bool {
        let sent = self.send_logged(header, &[IoSlice::new(packet)]);
        packet.zeroize();
        sent
    }

    /// Sends a GET `WindowPosted` event frame with its payload straight from the caller's buffer: one vectored send of
    /// the frame header and the event's leading fields (from the connection's reused buffer), the window bytes, then
    /// the `crc32c` field. Nothing copies the payload in user space (D36: the per-window `to_vec` and the encode into a
    /// packet buffer were about 5.6% of storage's GET CPU). The reused buffer holds a frame header, offsets and a CRC
    /// only, so it is wiped once, when the connection drops. The bytes are those [`Conn::send_frame`] would send for the
    /// same header and event (`a_get_window_frame_is_prosts_encoding`).
    #[cfg(feature = "data-path")]
    fn send_window(&self, header: &FrameHeader, w: &WindowRef<'_>) -> bool {
        let mut buf = self.send_buf.borrow_mut();
        buf.clear();
        buf.extend_from_slice(&header.encode());
        let split = w.encode_around(&mut buf);
        let (head, tail) = buf.split_at(split);
        self.send_logged(
            header,
            &[
                IoSlice::new(head),
                IoSlice::new(w.window),
                IoSlice::new(tail),
            ],
        )
    }

    fn send_logged(&self, header: &FrameHeader, parts: &[IoSlice<'_>]) -> bool {
        let sent = send_packet(&self.sock, parts, SEND_IDLE);
        if !sent.as_ref().is_ok_and(Duration::is_zero) {
            // the send blocked: what the peer sent meanwhile is read before the timer runs (`recv`)
            self.reading_since.set(None);
        }
        self.send_short
            .set(sent.as_ref().is_err_and(|(e, _)| short_of_memory(e)));
        match sent {
            Ok(waited) => {
                if waited >= SEND_TIMEOUT {
                    tracing::warn!(
                        frame = ?header.frame_type(),
                        stream = header.stream_id(),
                        waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                        "storage: a frame send waited for the peer to read"
                    );
                }
                true
            }
            Err((e, waited)) => {
                tracing::warn!(
                    frame = ?header.frame_type(),
                    stream = header.stream_id(),
                    errno = ?match &e {
                        SeqpacketError::Io(io) => io.raw_os_error(),
                        _ => None,
                    },
                    waited_ms = u64::try_from(waited.as_millis()).unwrap_or(u64::MAX),
                    short_of_memory = short_of_memory(&e),
                    bytes = parts.iter().map(|p| p.len()).sum::<usize>(),
                    send_cap = self.send_cap,
                    error = %e,
                    "storage: a frame send failed"
                );
                false
            }
        }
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

    /// SEAM-13 CT-ID-12 (INV-ID-10, INV-ID-11; §3.16 rule 2): when an entry the running feed applied revokes the lb's
    /// decision of this Ready session (`keys.admitted`, the per-request check's own O(1) read), closes the session and
    /// returns `true`; otherwise `false` and nothing is sent. The close is the existing wire: GOAWAY `REVOKED` (4) naming
    /// the last lb stream storage accepted, so the lb knows every later one was never processed, then the SESSION_ERROR
    /// `FAILED` `ID_ADMISSION_REVOKED` a revoked lb gets at HELLO; the caller then drops the connection. The drain budget
    /// is 0 (SEAM-08 §3.6 rule 11: `REVOKED` drains with none), so a Dispatch waiting on the lb ends at once (a PUT the
    /// lb reconciles, never replays). Every receive of a Ready session looks ([`Conn::recv_into`], and the Dispatch's
    /// keepalive), at least every [`POLL_SLICE_MS`] while the thread waits on the lb, so the close follows the apply within
    /// that slice; the budget is `watch::WATCH_TICK` (1 s; SEAM-13 and SEAM-08 name no detection budget, see its
    /// documentation). Logged at warn with the side, the lb's node, its decision (admission id and generation) and the
    /// session's lb instance; never a key or the decision's bytes. An entry revoking storage's own current decision
    /// closes the session the same way (INV-ID-11: the affected role drains and fences itself, whatever the lb's feed
    /// has applied), logged with `revoked = "storage"` and storage's own admission id and generation. Every send of a
    /// Dispatch's answer or event looks too ([`send_terminal`], `send_event`), so a Dispatch that never waits on the lb
    /// still answers nothing after the apply.
    fn close_if_revoked(&mut self, keys: &ReadyKeys) -> bool {
        let peer = keys.admitted.peer_revoked();
        if !peer && !keys.admitted.own_revoked() {
            return false;
        }
        // already closed here (a Dispatch cut mid-wait, then the Ready loop's next turn): nothing more is sent
        if self.session.phase() == Phase::Closed {
            return true;
        }
        let decision = keys.admitted.peer_decision().map(|d| &d.common);
        let (own_admission, own_generation) = keys.admitted.own_generation();
        tracing::warn!(
            side = "storage",
            peer = "lb",
            revoked = if peer { "lb" } else { "storage" },
            peer_node = %keys.lb_node.to_text(),
            peer_admission = %hex_id(decision.map_or(&[0; 16], |d| &d.admission_id)),
            peer_admission_generation = decision.map_or(0, |d| d.generation),
            own_admission = %hex_id(&own_admission),
            own_admission_generation = own_generation,
            lb_instance = %hex_id(&keys.lb.instance.instance_id),
            lb_instance_generation = keys.lb.instance.generation,
            code = IdCode::AdmissionRevoked.as_str(),
            "an admission decision of this session is revoked by the feed: GOAWAY REVOKED and the session is closed \
             (CT-ID-12)"
        );
        let now = self.now();
        let goaway = self.session.start_drain(GoAwayReason::Revoked, now);
        let _ = self.exec(goaway);
        // the machine's own SESSION_ERROR (it closes the machine, so a Dispatch cut here answers nothing more); its
        // `Close` is not executed, which would send a second, generic one
        let (status, error) = id_refusal(IdCode::AdmissionRevoked);
        for a in self.session.session_error(status, &error) {
            if let Action::Send { header, body } = a {
                let _ = self.send_frame(&header, &body);
            }
        }
        true
    }

    /// What the receive loop looks at on a Ready session: an lb session's revocation ([`Conn::close_if_revoked`]), or
    /// (S4.32 S5) a C4 session's revocation, expiry and admitted-set membership (`storage_peer`'s
    /// `Conn::close_if_peer_ended`). `true` once the session is closed.
    fn close_if_watched(&mut self, w: Watch<'_>) -> bool {
        match w {
            Watch::Lb(k) => self.close_if_revoked(k),
            #[cfg(feature = "data-path")]
            Watch::Peer(p) => self.close_if_peer_ended(p),
        }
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
        // inside a Dispatch (its window and event waits) the thread still holds its REQUEST: no placement release
        self.recv_inner(stop, None, false)
    }

    /// [`Conn::recv`], also returning [`Recv::Wake`] as soon as `wake` is readable (a finished META call). The Ready
    /// loop's wait for the next frame: the thread holds no request while it waits, so its placement unit is released.
    /// With `peer` (the session's keys), the session is closed once the feed revokes the lb's decision (CT-ID-12,
    /// [`Conn::close_if_revoked`]).
    fn recv_or_wake(
        &mut self,
        stop: &AtomicBool,
        wake: Option<BorrowedFd<'_>>,
        peer: Option<&ReadyKeys>,
    ) -> Recv {
        self.recv_into(stop, wake, true, None, peer.map(Watch::Lb))
    }

    /// S6.27 (`put_zero_copy`): [`Conn::recv`] that receives a packet of at most `frame_pool::FRAME_LEN` bytes into a
    /// pooled buffer of its own, handed back in `frame` (header included): its bytes never touch the connection's
    /// buffer, so a window decoded from it is a slice of the received memory. A larger packet, one whose length cannot
    /// be peeked, and every packet while a descriptor may ride (`take_fd`) are received into the connection's buffer as
    /// [`Conn::recv`] receives them (`frame` stays `None`).
    /// With `peer`, as [`Conn::recv_or_wake`]'s (CT-ID-12).
    #[cfg(feature = "data-path")]
    fn recv_owned(
        &mut self,
        stop: &AtomicBool,
        frame: &mut Option<prost::bytes::Bytes>,
        peer: Option<&ReadyKeys>,
    ) -> Recv {
        self.recv_into(stop, None, false, Some(frame), peer.map(Watch::Lb))
    }

    /// One packet into a pooled buffer ([`Conn::recv_owned`]): `None` when the packet is not for one (too large, or its
    /// length could not be peeked), and the plain receive then reads it.
    #[cfg(feature = "data-path")]
    fn recv_pooled(
        &self,
        frame: &mut Option<prost::bytes::Bytes>,
    ) -> Option<Result<usize, SeqpacketError>> {
        // MSG_PEEK | MSG_TRUNC: the waiting packet's full length, nothing consumed (one reader per socket)
        let len = match self.sock.peek_len() {
            Some(len) if len > 0 && len <= frame_pool::FRAME_LEN => len,
            _ => return None,
        };
        let mut buf = frame_pool::take();
        match self.sock.recv_frame(&mut buf) {
            Ok(n) => {
                debug_assert_eq!(n, len);
                *frame = Some(frame_pool::freeze(buf, n));
                Some(Ok(n))
            }
            Err(e) => {
                frame_pool::give_back(buf);
                Some(Err(e))
            }
        }
    }

    fn recv_inner(
        &mut self,
        stop: &AtomicBool,
        wake: Option<BorrowedFd<'_>>,
        idle_wait: bool,
    ) -> Recv {
        self.recv_into(stop, wake, idle_wait, None, None)
    }

    /// The one receive loop. With `peer` (a Ready session's [`Watch`], `None` before Ready), the feed's revocation of the
    /// lb's decision is looked at on every turn: before each wait of at most [`POLL_SLICE_MS`], and before each packet is
    /// read, so a REQUEST that arrives after the entry's apply is never served (CT-ID-12, [`Conn::close_if_revoked`]).
    /// (S4.32 S5) A C4 session's watch is looked at the same way ([`Conn::close_if_watched`]).
    fn recv_into(
        &mut self,
        stop: &AtomicBool,
        wake: Option<BorrowedFd<'_>>,
        idle_wait: bool,
        mut frame: Option<&mut Option<prost::bytes::Bytes>>,
        peer: Option<Watch<'_>>,
    ) -> Recv {
        loop {
            if stop.load(Ordering::Relaxed) {
                return if self.session.phase() == Phase::Ready {
                    Recv::Stop
                } else {
                    Recv::Closed
                };
            }
            // SEAM-13 INV-ID-11: (CT-ID-12) a revoked lb's session is closed within one slice, not only refused per request
            if peer.is_some_and(|k| self.close_if_watched(k)) {
                return Recv::Closed;
            }
            // SEAM-09 INV-TR-15: (S4.32 S5) a C4 session's windowed stage past its stall bound wakes the session thread,
            // which aborts it and frees its node budget, with no frame of the peer's to trigger it
            #[cfg(feature = "data-path")]
            if let Some(Watch::Peer(p)) = peer
                && p.stall_due()
            {
                return Recv::Wake;
            }
            if wake.is_some_and(|w| matches!(poll_in(w, 0), Ok(true))) {
                return Recv::Wake;
            }
            // packets that queued while this thread was blocked in a send (up to SEND_IDLE) are read before the timer
            // judges the peer silent: a PONG among them answers the outstanding PING (SEAM-08 §3.6 rule 10)
            let waiting = matches!(self.sock.ready(0), Ok(true));
            let since = self.reading_since.get().unwrap_or_else(Instant::now);
            self.reading_since.set(Some(since));
            if !waiting || since.elapsed() >= TIMER_DEFER {
                self.reading_since.set(None);
                let now = self.now();
                let timer = self.session.poll(now);
                if self.exec(timer) {
                    return Recv::Closed;
                }
                // nothing waiting in the Ready loop: this thread is about to wait, so it holds no load
                if idle_wait && !waiting {
                    placement_release();
                }
                match self.sock.ready_either(wake, POLL_SLICE_MS) {
                    Ok((_, true)) => return Recv::Wake,
                    Ok((false, false)) => continue,
                    Ok((true, false)) => {}
                    Err(_) => return Recv::Closed,
                }
            }
            // SEAM-13 INV-ID-11: (CT-ID-12) a packet that arrived during the wait is read only while the lb is not revoked
            if peer.is_some_and(|k| self.close_if_watched(k)) {
                return Recv::Closed;
            }
            // S6.27: a fresh receive; the previous call's pooled frame (if any) was the caller's
            if let Some(f) = frame.as_deref_mut() {
                *f = None;
            }
            #[cfg(feature = "data-path")]
            let pooled = match frame.as_deref_mut() {
                Some(f) if !self.take_fd => self.recv_pooled(f),
                _ => None,
            };
            #[cfg(not(feature = "data-path"))]
            let pooled: Option<Result<usize, SeqpacketError>> = None;
            let got = if let Some(got) = pooled {
                got
            } else if self.take_fd {
                // operator q44 R-E: until the bind, a packet may carry the relay pool's descriptor (one, CLOEXEC; a
                // packet with more, or with other control data, is refused by recv_with_fd)
                self.sock.recv_frame_with_fd(&mut self.buf).map(|(n, fd)| {
                    self.passed_fd = fd;
                    n
                })
            } else {
                self.sock.recv_frame(&mut self.buf)
            };
            let n = match got {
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
            // S6.27: a pooled packet is decoded from its own buffer; every other one from the connection's
            let packet = match frame.as_deref() {
                Some(Some(f)) => f.get(..n).unwrap_or_default(),
                _ => self.buf.get(..n).unwrap_or_default(),
            };
            let decoded = frame::decode_datagram(packet, limits).map(|(h, _)| h);
            // Quiet placement (SEAM-19 §3.10): a REQUEST makes this session thread one unit of load until it next waits
            if decoded
                .as_ref()
                .is_ok_and(|h| h.frame_type() == FrameType::Request)
            {
                placement_hold();
            }
            match decoded {
                Ok(h) => return Recv::Frame(h, n),
                Err(e) => {
                    // a pooled packet is wiped as its buffer goes back (`frame_pool`)
                    match frame.as_deref_mut() {
                        Some(f) if f.is_some() => *f = None,
                        _ => self.wipe(n),
                    }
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

    /// S6.27: [`Conn::feed`] for a frame received into a pooled buffer ([`Conn::recv_owned`]), `body` its body.
    #[cfg(feature = "data-path")]
    fn feed_body(&mut self, h: FrameHeader, body: &[u8]) -> bool {
        let now = self.now();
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

impl<S: Wire> Drop for Conn<S> {
    /// Closes cleanly. A peer frame still queued on our side when we close makes the kernel report `ECONNRESET` to the
    /// peer before its queued data, which would lose the SESSION_ERROR or GOAWAY just sent (an lb may pipeline a
    /// REQUEST behind HELLO_FINISH, SEAM-08 rule 15). So: shut our write side (the peer reads our last frame, then
    /// EOF), discard what is queued (bounded, non-blocking), and wipe the buffer.
    fn drop(&mut self) {
        // a session that ends while holding a request gives its unit of quiet-placement load back
        placement_release();
        self.sock.close(&mut self.buf[..]);
        self.buf.zeroize();
    }
}

/// The session keys of a Ready session, kept for D9-1 (Dispatch admission) and D9-3 (permits). Both zeroize on drop.
/// Q8 adds what the META arm needs: the negotiated features and the verified lb's node.
struct ReadyKeys {
    /// Moved into the exec server's session state when this process has one (D9-4), else held until the end.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    cap_key: Option<SessionCapKey>,
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    permit_key: Option<PermitKey>,
    /// D9-4: the verified lb, for the exec server.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    lb: LbExecPeer,
    /// The session's negotiated feature set (`validate_meta_envelope` checks `required` and bit 15 against it).
    negotiated: FeatureSet,
    /// The lb's node from its verified admission decision (SEAM-13 §3.15a check 4), never from the HELLO.
    lb_node: NodeId,
    /// WP-D3-17 L2a: the per-exec-request check's inputs ([`ExecAdmission::check`]): storage's current own decision and
    /// the identity's clock.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    admitted: ExecAdmission,
    /// WP-D3-17 L2: storage as the exec worker under the decision this session's HELLO_ACK presented.
    #[cfg(feature = "data-path")]
    own_local: Option<(nv_stx_kernel::authority::LocalService, [u8; 16])>,
    /// S5.6-3a-R1: the session's charge to the lb pool, released when the session's keys drop.
    _charge: session_budget::RoleCharge,
}

/// WP-D3-17 L2a and L2b: what every exec request of a session is held to, read in O(1) with no signature check (SEAM-13
/// INV-ID-31): storage's own current decision's `not_after_ms` (it moves with each accepted refresh), the lb peer's
/// decision's `not_after_ms` (the lb re-forms its sessions on a refreshed decision, L2a), and, with a feed, whether an
/// entry the feed applied revokes the lb's decision ([`RevocationCheck`]: one atomic load while the applied set has not
/// grown).
#[derive(Clone)]
pub(crate) struct ExecAdmission {
    own: Arc<HeldDecision>,
    clock: Clock,
    /// The lb's decision's `not_after_ms`, as verified at HELLO.
    peer_not_after_ms: u64,
    /// The feed and the lb's verified decision, when a feed is configured.
    peer_revocation: Option<(Arc<RunningFeed>, Arc<RevocationCheck>)>,
}

/// Why an exec request was refused for an expired or revoked decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExecExpired {
    /// Storage's own current decision passed its `not_after`.
    Own,
    /// The identity's clock gave no trusted time (`product_start::synced_clock`'s 0: the kernel clock unsynchronised,
    /// its error over the bound, or the read failed), so no decision can be shown unexpired.
    NoTrustedTime,
    /// (L2b) The lb's decision of this session passed its `not_after`.
    Peer,
    /// (L2b) An entry the revocation feed applied revokes the lb's decision of this session.
    PeerRevoked,
    /// (CT-ID-12) An entry the revocation feed applied revokes storage's own current decision: storage fences itself
    /// (SEAM-13 INV-ID-11), whether or not the lb's feed has applied the entry yet.
    OwnRevoked,
}

impl ExecExpired {
    fn reason(self) -> &'static str {
        match self {
            Self::Own => "storage's own admission decision expired",
            Self::OwnRevoked => "the revocation feed revoked storage's own admission decision",
            Self::NoTrustedTime => "no trusted time: the identity's clock is unsynchronised",
            Self::Peer => "the lb's admission decision of this session expired",
            Self::PeerRevoked => {
                "the revocation feed revoked the lb's admission decision of this session"
            }
        }
    }

    /// The registered SEAM-13 code the refusal carries: `ID_ADMISSION_EXPIRED` for an expired decision,
    /// `ID_ADMISSION_REVOKED` for a revoked one, `ID_TIME_UNTRUSTED` (retry with backoff) when there is no trusted time
    /// to judge it by.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    fn code(self) -> IdCode {
        match self {
            Self::Own | Self::Peer => IdCode::AdmissionExpired,
            Self::PeerRevoked | Self::OwnRevoked => IdCode::AdmissionRevoked,
            Self::NoTrustedTime => IdCode::TimeUntrusted,
        }
    }
}

/// SEAM-13 §3.10 rule 2's expiry half for one exec request at `now_ms`: storage's own decision strictly before its
/// `not_after_ms`, the same edge `verify_decision` refuses at. A `now_ms` of 0 is no trusted time (the product clock's
/// unsynchronised answer) and refuses, whatever the decision says, as the product start does.
pub(crate) fn exec_admitted_at(own_not_after_ms: u64, now_ms: u64) -> Result<(), ExecExpired> {
    // SEAM-13 INV-ID-09: no trusted time never extends a decision's validity (fail closed, as product_start::check_with)
    if now_ms == 0 {
        return Err(ExecExpired::NoTrustedTime);
    }
    if now_ms >= own_not_after_ms {
        return Err(ExecExpired::Own);
    }
    Ok(())
}

/// (L2b) The lb peer's half of one exec request at `now_ms`: its decision strictly before its `not_after_ms`, then no
/// applied entry revoking it (`revoked`, asked only for an unexpired decision).
#[cfg_attr(not(feature = "data-path"), allow(dead_code))]
pub(crate) fn exec_peer_admitted_at(
    peer_not_after_ms: u64,
    now_ms: u64,
    revoked: impl FnOnce() -> bool,
) -> Result<(), ExecExpired> {
    // SEAM-13 INV-ID-09: the lb's decision past its not_after serves nothing more on this session
    if now_ms >= peer_not_after_ms {
        return Err(ExecExpired::Peer);
    }
    // SEAM-13 INV-ID-11: a revoked lb is cut off on its established session, within the feed's delivery time
    if revoked() {
        return Err(ExecExpired::PeerRevoked);
    }
    Ok(())
}

impl ExecAdmission {
    /// (S4.32 S5, MED-4) A Ready C4 session's check, the lb session's own source: storage's current decision `own` on
    /// `clock`, and the peer's decision `peer` as verified at HELLO (its `not_after_ms` and, with `feed`, its revocation
    /// check). Either side's expiry or revocation then ends the session (`storage_peer::PeerWatch`, `peer_dial`).
    #[cfg(feature = "data-path")]
    pub(crate) fn of_peer(
        own: Arc<HeldDecision>,
        clock: Clock,
        peer: &nv_stx_identity::decision::AdmissionDecision,
        feed: Option<Arc<RunningFeed>>,
    ) -> Self {
        Self {
            own,
            clock,
            peer_not_after_ms: peer.common.not_after_ms,
            peer_revocation: feed.map(|f| (f, Arc::new(RevocationCheck::new(peer.clone())))),
        }
    }

    /// [`exec_admitted_at`], then [`exec_peer_admitted_at`], on the identity's clock now.
    #[cfg_attr(not(feature = "data-path"), allow(dead_code))]
    fn check(&self) -> Result<(), ExecExpired> {
        let (now_ms, _) = (self.clock)();
        // SEAM-13 INV-ID-31: loads and a clock read, no signature check per request
        exec_admitted_at(self.own.not_after_ms(), now_ms)?;
        self.peer_at(now_ms)
    }

    /// (L2b review HIGH 1) The lb peer's half alone, on the identity's clock now: what every META call (C2, through the
    /// metadata adapter) and every `BindRelayPool` of the session is held to, as Dispatch and `ReserveCredits` are. A
    /// clock that gives no trusted time (0) refuses: an expiry it cannot judge is never served (fail closed, as
    /// [`exec_admitted_at`]).
    fn check_peer(&self) -> Result<(), ExecExpired> {
        let (now_ms, _) = (self.clock)();
        // SEAM-13 INV-ID-09: no trusted time never extends the lb's decision
        if now_ms == 0 {
            return Err(ExecExpired::NoTrustedTime);
        }
        self.peer_at(now_ms)
    }

    /// [`exec_peer_admitted_at`] at `now_ms`, with the feed's O(1) revocation checks when a feed runs: storage's own
    /// current decision first (CT-ID-12: a revoked storage fences itself, INV-ID-11), then the lb's.
    fn peer_at(&self, now_ms: u64) -> Result<(), ExecExpired> {
        if self.own_revoked() {
            return Err(ExecExpired::OwnRevoked);
        }
        // SEAM-13 INV-ID-31: loads and a clock read, no signature check per request
        exec_peer_admitted_at(self.peer_not_after_ms, now_ms, || self.peer_revoked())
    }

    /// Whether an entry the running feed applied revokes storage's own current decision (the one a refresh last
    /// installed; its [`RevocationCheck`] is built with it, so O(1) while the applied set has not grown); `false`
    /// without a feed. Storage's own feed is the session's (`peer_revocation`'s), so the lb's feed lagging never keeps a
    /// revoked storage serving (SEAM-13 INV-ID-11: the affected role drains and fences itself).
    fn own_revoked(&self) -> bool {
        self.peer_revocation.as_ref().is_some_and(|(f, _)| {
            self.own
                .current()
                .revocation
                .0
                .as_ref()
                .is_some_and(|c| c.revoked(&f.client))
        })
    }

    /// Storage's own current decision, for CT-ID-12's log line when it is the revoked one.
    fn own_generation(&self) -> ([u8; 16], u64) {
        let d = self.own.current();
        (d.admission_id, d.generation)
    }

    /// Whether an entry the running feed applied revokes the lb's decision of this session (O(1) while the applied set
    /// has not grown, [`RevocationCheck`]); `false` without a feed. The per-request check and CT-ID-12's session close
    /// ([`Conn::close_if_revoked`]) read it alike.
    fn peer_revoked(&self) -> bool {
        self.peer_revocation
            .as_ref()
            .is_some_and(|(f, c)| c.revoked(&f.client))
    }

    /// The lb's decision this session's revocation check holds, when a feed runs (for CT-ID-12's log line).
    fn peer_decision(&self) -> Option<&nv_stx_identity::decision::AdmissionDecision> {
        self.peer_revocation.as_ref().map(|(_, c)| c.decision())
    }
}

/// (L2b review HIGH 1) A META request refused by [`ExecAdmission::check_peer`] before the metadata adapter is called:
/// SEAM-13's registered code (`ID_ADMISSION_REVOKED` for a revoked lb, `ID_ADMISSION_EXPIRED` for one past its
/// `not_after`, `ID_TIME_UNTRUSTED` with no trusted time) under its SEAM-08 status, logged at warn with the reason.
fn meta_peer_refusal(why: ExecExpired) -> MetaRefusal {
    let code = why.code();
    tracing::warn!(
        reason = why.reason(),
        code = code.as_str(),
        "META: request refused before the metadata adapter, the lb's admission decision of this session is revoked or \
         expired"
    );
    id_refusal(code)
}

fn serve_connection(sock: SeqpacketSocket, ctx: &ProcessCtx, stop: &AtomicBool) {
    let Ok(cred) = sock.peer_cred() else {
        return;
    };
    // SEAM-09 OD-TR-05: the bed's same-uid rule or the product's account rule; any other peer is closed with no bytes
    let lb_pid = match admit_peer(ctx.ids, cred, ctx.rule) {
        Ok(p) => p,
        Err(r) => {
            tracing::warn!(reason = ?r, "nvrpc/1 connection closed: peer refused");
            return;
        }
    };
    serve_admitted(sock, cred, lb_pid, ctx, stop);
}

/// One connection whose peer [`admit_peer`] admitted (`cred`, its pid `lb_pid`): the handshake, then the session.
fn serve_admitted(
    sock: SeqpacketSocket,
    cred: PeerCred,
    lb_pid: u32,
    ctx: &ProcessCtx,
    stop: &AtomicBool,
) {
    if rustix::net::sockopt::set_socket_timeout(
        &sock,
        rustix::net::sockopt::Timeout::Send,
        Some(SEND_TIMEOUT),
    )
    .is_err()
    {
        return;
    }
    let send_cap = send_cap(&sock);
    let mut conn = Conn {
        sock,
        session: Session::new(Side::Acceptor, SessionConfig::default(), 0),
        started: Instant::now(),
        buf: Zeroizing::new(Vec::new()),
        reading_since: std::cell::Cell::new(None),
        send_short: std::cell::Cell::new(false),
        send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
        send_cap,
        relay: None,
        relay_slots: None,
        take_fd: false,
        passed_fd: None,
    };
    serve_session(&mut conn, ctx, Channel::Uds { cred, lb_pid }, stop);
}

/// How the session's peer reached storage (S5.6-3a): `rpc.sock`, with the lb's kernel-reported credentials, or the
/// `storage.rpc` mTLS listener, whose TLS session ([`Wire::mtls`]) gives the peer's chain and both exporters.
#[derive(Clone, Copy)]
enum Channel {
    Uds { cred: PeerCred, lb_pid: u32 },
    Mtls,
}

/// The handshake, then the session, on `conn` (either [`Wire`]).
fn serve_session<S: Wire>(
    conn: &mut Conn<S>,
    ctx: &ProcessCtx,
    channel: Channel,
    stop: &AtomicBool,
) {
    conn.size_buffer();
    let Some(opened) = handshake(conn, ctx, channel, stop) else {
        return;
    };
    #[cfg_attr(not(feature = "data-path"), allow(unused_mut))]
    let mut keys = match opened {
        Opened::Lb(k) => k,
        // S4.32 S4: a C4 session serves PEER only
        #[cfg(feature = "data-path")]
        Opened::Storage(p) => {
            if let Some(peers) = ctx.storage_peers.as_deref() {
                storage_peer::serve_peer(conn, peers, p, stop);
            }
            return;
        }
    };
    match channel {
        Channel::Uds { .. } => tracing::info!("nvrpc/1 session ready"),
        // S5.6-3a (XO ruling Q1): the TCP session's payload profile is declared and logged, never a silent fallback
        Channel::Mtls => tracing::info!(
            transport = "storage.rpc mTLS",
            payload_profile = tcp::COMPAT_PROFILE,
            payload = "inline nvrpc frames",
            "nvrpc/1 session ready"
        ),
    }
    // D9-4 PILOT: the session's keys move into its exec state, which zeroizes them on drop
    #[cfg(feature = "data-path")]
    let mut exec = match (&ctx.exec, keys.cap_key.take(), keys.permit_key.take()) {
        (Some(e), Some(cap), Some(permit)) => Arc::clone(e).open(
            keys.lb.clone(),
            cap,
            permit,
            (ctx.instance_id, ctx.instance_generation),
            keys.own_local,
        ),
        _ => None,
    };
    #[cfg(feature = "data-path")]
    serve(conn, ctx, &keys, exec.as_deref_mut(), stop);
    #[cfg(not(feature = "data-path"))]
    serve(conn, ctx, &keys, None, stop);
    #[cfg(feature = "data-path")]
    drop(exec);
    drop(keys);
}

/// A build with no exec server: EXEC is refused like every unserved service.
#[cfg(not(feature = "data-path"))]
enum NoExec {}

#[cfg(feature = "data-path")]
type ExecArm<'a> = Option<&'a mut (dyn ExecConn + 'static)>;
#[cfg(not(feature = "data-path"))]
type ExecArm<'a> = Option<&'a mut NoExec>;

/// HELLO → HELLO_ACK → HELLO_FINISH (plan §3 steps 2-6). `None` after any refusal (already sent).
fn handshake<S: Wire>(
    conn: &mut Conn<S>,
    ctx: &ProcessCtx,
    channel: Channel,
    stop: &AtomicBool,
) -> Option<Opened> {
    let ident = &ctx.ident;
    // S5.6-3a: an mTLS session's facts come from its own TLS session, never from a HELLO field
    let mtls = match (channel, conn.sock.mtls()) {
        (Channel::Uds { .. }, None) => None,
        (Channel::Mtls, Some(t)) => match t.facts() {
            Some(f) => Some(f),
            None => {
                conn.refuse(id_refusal(IdCode::KeyPossessionFailed), "TLS session");
                return None;
            }
        },
        _ => {
            conn.refuse(internal(), "channel");
            return None;
        }
    };
    // S5.6-3a (XO ruling Q1): payload inline over TCP only under the declared compat profile; a storage that has not
    // declared it refuses the session before reading its HELLO
    if mtls.as_ref().is_some_and(|f| !f.profile_declared) {
        conn.refuse(
            (
                RpcStatus::DeclinedIneligible,
                NvStxError::builder(rpc::RPC_DECLINED_INELIGIBLE).build(),
            ),
            "TCP payload profile not declared",
        );
        return None;
    }
    let transport = if mtls.is_some() {
        Transport::Mtls
    } else {
        Transport::Uds
    };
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
    let vh = match hello::validate_hello(raw, transport, Side::Initiator) {
        Ok(v) => v,
        Err(e) => {
            conn.refuse(hello_refusal(e), "HELLO invalid");
            return None;
        }
    };
    // S4.32 S4: a Storage-role HELLO over mTLS, on a process given its admitted storage peers, opens a C4 session;
    // otherwise it takes the lb checks below and is refused ID_ROLE_MISMATCH, as before
    #[cfg(feature = "data-path")]
    if vh.role == ServiceRole::Storage
        && let (Some(f), Some(peers)) = (&mtls, ctx.storage_peers.as_deref())
    {
        return storage_peer::handshake_storage(conn, ctx, &vh, f, peers, stop)
            .map(Opened::Storage);
    }
    // step 3: the lb's identity (SEAM-13 §3.15a checks 1-4)
    // S5.6-3a: over mTLS the chain is the one the TLS handshake proved, and its identity and admission URIs must name
    // the node and admission of the verified decision (the admitted record, never a configured pin)
    let verified = match &mtls {
        None => verify_lb(&vh, ident),
        Some(f) => verify_lb_with(&vh, &f.peer_chain, ident)
            .and_then(|lb| mtls_names_decision(&f.peer_chain, &lb).map(|()| lb)),
    };
    let lb = match verified {
        Ok(v) => v,
        Err(r) => {
            conn.refuse(r, "lb identity");
            return None;
        }
    };
    // S5.6-3a-R1 (SEAM-08 INV-RPC-16): charged to the lb pool by the verified role, before HELLO_ACK; a full pool
    // closes the session as the accept-level cap does
    let charge = ctx.budget.admit(session_budget::BudgetRole::Lb, lb.node)?;
    // S5.6-3a: a TCP session never offers bit 19 (the lb's relay pool is a local descriptor)
    let Some(ours) = local_hello_for(
        ctx.meta.is_some(),
        ctx.meta.as_ref().is_some_and(|m| m.serves_meter()),
        mtls.is_none() && relay_offered(),
    ) else {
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
    let features = negotiated.features;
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
    // A Unix session: the key shares and our SO_PEERCRED binding. An mTLS session (S5.6-3a): no key share (SEAM-08
    // §3.6), the all-zero shares digest, and the TLS exporter binding under EXPORTER-nv-stx-peer-binding-v1 (SEAM-13
    // §3.14), which both ends of this TLS session compute alike and no other session can
    let (share, our_share, shares_digest, binding_transport, our_binding) = match &mtls {
        None => {
            let Ok(share) = CapKeyShare::generate() else {
                conn.refuse(internal(), "key share");
                return None;
            };
            let our_share = share.public_share().to_vec();
            let Some(digest) = peer_binding::cap_key_shares_digest(&vh.cap_key_share, &our_share)
            else {
                conn.refuse(id_refusal(IdCode::KeyPossessionFailed), "key share");
                return None;
            };
            (
                Some(share),
                our_share,
                digest,
                BindingTransport::UnixSeqpacket,
                // SEAM-13 INV-ID-55: our own SO_PEERCRED values over the exact bound socket path (§3.14)
                peer_binding::unix_transport_binding(
                    &ctx.socket_path,
                    ctx.ids.euid,
                    ctx.gid,
                    ctx.pid,
                ),
            )
        }
        Some(f) => (
            None,
            Vec::new(),
            peer_binding::MTLS_CAP_KEY_SHARES_DIGEST,
            BindingTransport::Mtls,
            f.binding,
        ),
    };
    let acceptor = Endpoint {
        node_id: ident.node_id,
        role: STORAGE_ROLE,
        instance_generation: ctx.instance_generation,
    };
    let ours_fields = TranscriptFields {
        transport: binding_transport,
        initiator: lb.endpoint,
        acceptor,
        initiator_nonce: vh.nonce,
        acceptor_nonce: nonce,
        transport_binding: our_binding,
        cap_key_shares_digest: shares_digest,
    };
    let Ok(proof) = peer_binding::sign_proof(
        &*ident.keystore,
        KEY_NAME,
        &ours_fields,
        SignerSide::Acceptor,
        ident.bundle_generation,
    ) else {
        conn.refuse(internal(), "own proof");
        return None;
    };
    // SEAM-14 INV-AUZ-42: the key is derived before the ack is sent; a refused lb share is never a Ready session
    // over mTLS the key (SEAM-14 §3.15) is the TLS exporter under EXPORTER-nv-stx-capability-v1 with context
    // initiator_nonce ‖ acceptor_nonce, never the peer-binding exporter
    let derived = match (share, &mtls) {
        (Some(share), None) => SessionCapKey::derive_uds(
            share,
            &vh.cap_key_share,
            &vh.nonce,
            &nonce,
            cap_key_id.get(),
        )
        .ok(),
        (None, Some(_)) => conn
            .sock
            .mtls()
            .and_then(|t| t.capability_exporter(&vh.nonce, &nonce))
            .map(|x| SessionCapKey::from_tls_exporter(x, cap_key_id.get())),
        _ => None,
    };
    let cap_key = match derived {
        Some(k) => k,
        None => {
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
    // WP-D3-17 L2: one snapshot of storage's current decision: its bytes and the admission_ref naming it are sent
    // together, and the session's exec worker runs under the same one
    let own = ident.held.current();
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
            // SEAM-11 OD-TOP-02: no instance registry yet; a random 16-byte InstanceId at generation 1 per process, or
            // (D9-4, bed-config-source) the bed's holders[] row for this node, which ResolveRead's candidates name
            instance: Some(proto::InstanceRef {
                instance_id: ctx.instance_id.to_vec(),
                generation: ctx.instance_generation,
            }),
            // SEAM-11 OD-TOP-04: no cluster topology counter yet. SEAM-08 INV-RPC-24: the worker's one topology
            // generation (`exec::topology_generation`), the one its placement snapshot holds and its Dispatch pins match
            topology: Some(proto::Topology {
                site: t.site.clone(),
                rack: t.rack.clone(),
                server: t.server.clone(),
                topology_generation: crate::exec::topology_generation().get(),
            }),
            admission_result: own.bytes.clone(),
            admission_ref: Some(ident.admission_ref(&own)),
            authorized_namespaces_generation: 1,
            max_frame_body: ours.limits.max_frame_body,
            max_streams: ours.limits.max_streams,
            initial_event_credits: ours.limits.initial_event_credits,
            // TransportKind::LocalIpc (0x01, SEAM-09), the local owned relay; none on mTLS (S5.6-3a: the payload rides
            // inline in nvrpc frames under the declared compat profile, which names no SEAM-09 transport kind)
            payload_transports: if mtls.is_some() { Vec::new() } else { vec![1] },
            nonce: nonce.to_vec(),
            channel_binding_proof: proof,
            trust_bundle_generation: ident.bundle_generation,
            // an mTLS HELLO carries neither (SEAM-08 §3.6); TLS proved the chain and the exporter gives the key
            service_cert_chain: if mtls.is_some() {
                Vec::new()
            } else {
                ident.chain.clone()
            },
            cap_key_share: our_share,
            // D36 (c): named with bit 20 offered (`local_hello`), else 0
            max_early_windows: if ours.offer.supported().contains(Feature::EXEC_EARLY_WINDOWS) {
                early_windows_cap()
            } else {
                0
            },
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
    let lb_binding = match channel {
        // SEAM-13 INV-ID-57: the lb's own credentials as the kernel reports them, over the same path (§3.14)
        Channel::Uds { cred, lb_pid } => {
            peer_binding::unix_transport_binding(&ctx.socket_path, cred.uid, cred.gid, lb_pid)
        }
        // the one exporter value of this TLS session: a proof made on another connection never verifies here
        Channel::Mtls => our_binding,
    };
    let lb_fields = TranscriptFields {
        transport_binding: lb_binding,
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
    // operator q44 R-E: the lb binds its relay pool after Ready, with the descriptor on that request's packet
    conn.take_fd = mtls.is_none() && features.contains(Feature::TRANSPORT_LOCAL_RELAY);
    Some(Opened::Lb(ReadyKeys {
        cap_key: Some(cap_key),
        permit_key: Some(permit_key),
        lb: lb.exec.clone(),
        negotiated: features,
        // SEAM-13 INV-ID-57: the META peer is the node the verified decision names, never a HELLO field
        lb_node: lb.node,
        admitted: ExecAdmission {
            own: Arc::clone(&ident.held),
            clock: ident.clock,
            peer_not_after_ms: lb.not_after_ms,
            peer_revocation: ident
                .feed
                .as_ref()
                .map(|f| (Arc::clone(f), Arc::new(RevocationCheck::new(lb.decision)))),
        },
        #[cfg(feature = "data-path")]
        own_local: ident.local_of(&own),
        _charge: charge,
    }))
}

/// What a handshake opened: an lb session, or (S4.32 S4) a C4 storage peer session.
#[allow(
    clippy::large_enum_variant,
    reason = "one per session, moved once into the session's serve loop; boxing would add an allocation to every lb session"
)]
enum Opened {
    Lb(ReadyKeys),
    #[cfg(feature = "data-path")]
    Storage(storage_peer::ReadyPeer),
}

/// Answers a REQUEST before D9-1 serves any method: `METHOD_UNSUPPORTED` with a SEAM-20 `ErrorStatus`, never OK
/// (plan §6: status 8 over `DECLINED_INELIGIBLE`, which would invite the lb to try an alternate for a method no
/// storage serves yet).
fn answer_unsupported<S: Wire>(conn: &mut Conn<S>, stream_id: u64) -> bool {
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

/// S4.32 slice S2 (SEAM-08 §3.1, §3.23): a C4 PEER `REQUEST` on a session [`serve`] runs. The handshake admits only a
/// verified `Lb` peer (role checked against its admission decision, never the HELLO alone), and PEER is served only
/// between two storage instances ([`nv_stx_rpc::peer::session_allowed`]), so it is answered `METHOD_UNSUPPORTED` and
/// never reaches the peer target (`exec::peer_stage`). The Storage-role HELLO admission, which opens a C4 session to
/// that target, is a follow-up slice.
fn answer_peer_on_lb<S: Wire>(conn: &mut Conn<S>, stream_id: u64) -> bool {
    // SEAM-08 INV-RPC-05: an lb session never reaches the peer service
    if nv_stx_rpc::peer::session_allowed(ServiceRole::Storage, ServiceRole::Lb) {
        tracing::error!("C4 PEER: the session gate admitted an lb; the request is refused");
    }
    tracing::warn!(
        "C4 PEER request on an lb session refused: PEER is served only between storage instances"
    );
    answer_unsupported(conn, stream_id)
}

/// The stand-in `ErrorStatus` code of an envelope refusal (§3.28: it keeps its `ExecError` status; the code says why).
fn envelope_error(status: RpcStatus) -> NvStxError {
    match status {
        // SEAM-08 INV-RPC-05: an unknown method or a required feature not negotiated is refused, never stripped
        RpcStatus::MethodUnsupported | RpcStatus::RequiredFeatureUnknown => {
            NvStxError::builder(err::ERR_UNSUPPORTED).build()
        }
        RpcStatus::ProtocolViolation => NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build(),
        other => session_error_for(other),
    }
}

/// The encoded `ResponseEnvelope` for one META request (Q8; SEAM-08 §3.28 "META bodies", nv-stx8's status rule of
/// SEAM-08 0.11), in a zeroizing buffer (a method 4 answer holds the scoped signing key, INV-RPC-19). In order:
/// 1. an undecodable envelope: 21 `PROTOCOL_VIOLATION` (M1);
/// 2. `validate_meta_envelope` (method, header, no `commit_id`, the body's member and bound, bit 15 negotiated and
///    required for method 8): a refusal keeps its `ExecError` status, and the host is never called;
/// 3. `host.serve_meta` for `peer = (lb_node, Lb)`, within the envelope's relative budget;
/// 4. OK carries the method's body member; a failure carries no body, `meta_status_for(method, kind)` and the error's
///    own `ErrorStatus`.
pub(crate) fn meta_response(
    host: &dyn MetaServe,
    env: Result<proto::Envelope, prost::DecodeError>,
    negotiated: FeatureSet,
    lb_node: NodeId,
) -> Zeroizing<Vec<u8>> {
    let outcome = meta_call(env, negotiated, lb_node).and_then(|c| {
        meta_outcome(
            c.wire_method,
            host.serve_meta(&c.peer, c.method, &c.body, c.budget),
        )
    });
    meta_encode(outcome)
}

/// A validated META request, owned, ready for the host (steps 1-2 of [`meta_response`] passed).
struct MetaCall {
    wire_method: u32,
    method: u16,
    peer: ServiceInstanceRef,
    body: Zeroizing<Vec<u8>>,
    budget: Duration,
}

/// A refusal before or by the host: the response's status and its `ErrorStatus`.
type MetaRefusal = (RpcStatus, NvStxError);

/// Steps 1 and 2 of [`meta_response`]: the envelope decoded and validated, the peer taken from the verified admission.
fn meta_call(
    env: Result<proto::Envelope, prost::DecodeError>,
    negotiated: FeatureSet,
    lb_node: NodeId,
) -> Result<MetaCall, MetaRefusal> {
    let env = env.map_err(|_| {
        (
            RpcStatus::ProtocolViolation,
            envelope_error(RpcStatus::ProtocolViolation),
        )
    })?;
    // SEAM-08 INV-RPC-05: every envelope rule runs before the adapter is called (§3.28)
    let req = meta::validate_meta_envelope(&env, negotiated).map_err(|e: ExecError| {
        let st = e.status();
        (st, envelope_error(st))
    })?;
    let body = match req {
        MetaRequest::ResolveRead(b)
        | MetaRequest::LookupCredential(b)
        | MetaRequest::ReadPolicyState(b)
        | MetaRequest::ListObjects(b)
        | MetaRequest::ListBuckets(b)
        | MetaRequest::ListUploads(b)
        | MetaRequest::ListParts(b)
        // S4.20 slice 1: only with bit 14 negotiated and required (validate_meta_envelope)
        | MetaRequest::AppendMeterCheckpoint(b)
        | MetaRequest::ReadClusterMembership(b)
        // S4.21 5b-2: likewise bit 14, and no EnvelopeScope (the adapter takes the producer's node from `peer` below)
        | MetaRequest::OwnMeterProducer(b) => b,
    };
    // only 1, 4, 7, 8, 10, 11, 12, 13, 14 and 15 pass validate_meta_envelope, so the conversion cannot fail; never an
    // `as` cast (L1)
    let method = u16::try_from(env.method).map_err(|_| {
        (
            RpcStatus::MethodUnsupported,
            envelope_error(RpcStatus::MethodUnsupported),
        )
    })?;
    // SEAM-13 INV-ID-57: the peer is the lb node its verified admission decision names, never a HELLO field
    let peer = ServiceInstanceRef {
        node: lb_node,
        role: ServiceRole::Lb,
    };
    Ok(MetaCall {
        wire_method: env.method,
        method,
        peer,
        body: Zeroizing::new(body.to_vec()),
        budget: Duration::from_millis(u64::from(env.budget_ms)),
    })
}

/// Step 3's result as the response's outcome.
fn meta_outcome(
    wire_method: u32,
    served: Result<Zeroizing<Vec<u8>>, MetaFailure>,
) -> Result<(u32, Zeroizing<Vec<u8>>), MetaRefusal> {
    match served {
        Ok(answer) => Ok((wire_method, answer)),
        Err(MetaFailure::MethodUnsupported) => Err((
            RpcStatus::MethodUnsupported,
            envelope_error(RpcStatus::MethodUnsupported),
        )),
        // SEAM-08 INV-RPC-32: the status follows the failure's kind (12, 3, 13 or 23), never OK or INTERNAL
        Err(MetaFailure::Failed(e)) => Err((meta::meta_status_for(wire_method, e.kind()), e)),
    }
}

/// Step 4 of [`meta_response`]: the encoded `ResponseEnvelope`, in a zeroizing buffer.
fn meta_encode(outcome: Result<(u32, Zeroizing<Vec<u8>>), MetaRefusal>) -> Zeroizing<Vec<u8>> {
    use proto::response_envelope::Body;
    // SEAM-08 INV-RPC-28: (S4.7) a response is held to its request kind's bound on send as the lb holds it on receive:
    // 128 KiB for a ReadPolicyState answer, 64 KiB for every other kind (`exec::response_body_max`)
    let bound = match &outcome {
        Ok((method, _)) => nv_stx_rpc::exec::response_body_max(service::META, *method),
        Err(_) => nv_stx_rpc::exec::FRAME_BODY_MAX,
    };
    let bound = usize::try_from(bound).unwrap_or(usize::MAX);
    let mut resp = match outcome {
        Ok((method, mut answer)) => {
            // the answer's allocation moves into the body (no copy); `Body` wipes a CredentialAnswer on drop
            let bytes = core::mem::take(&mut *answer);
            let (body, required) = match method {
                meta::method::RESOLVE_READ => (Body::LbReadPlan(bytes), None),
                meta::method::LOOKUP_CREDENTIAL => (Body::CredentialAnswer(bytes), None),
                // XO ruling R1 (6 November 2026): one ListObjectsV2 page; no feature bit
                meta::method::LIST_OBJECTS => (Body::ListObjectsAnswer(bytes), None),
                // bucket ops PR2a (6 November 2026): the namespace's buckets for ListBuckets; no feature bit
                meta::method::LIST_BUCKETS => (Body::ListBucketsAnswer(bytes), None),
                // pilot multipart listing: one page each; no feature bit
                meta::method::LIST_UPLOADS => (Body::ListUploadsAnswer(bytes), None),
                meta::method::LIST_PARTS => (Body::ListPartsAnswer(bytes), None),
                // S4.20 slice 1 (SEAM-08 OD-RPC-19): the meter answer under bit 14, never the PolicyStateAnswer member
                meta::method::APPEND_METER_CHECKPOINT => (
                    Body::AppendMeterCheckpointAnswer(bytes),
                    Some(
                        FeatureSet::EMPTY
                            .with(Feature::META_METER_CHECKPOINT)
                            .into(),
                    ),
                ),
                // S6.23 M5a (bed only): the stored ClusterMembership value, empty for no record; no feature bit
                meta::method::READ_CLUSTER_MEMBERSHIP => (Body::ClusterMembership(bytes), None),
                // S4.21 5b-2: the lb's own producer, under bit 14 like method 7
                meta::method::OWN_METER_PRODUCER => (
                    Body::OwnMeterProducerAnswer(bytes),
                    Some(
                        FeatureSet::EMPTY
                            .with(Feature::META_METER_CHECKPOINT)
                            .into(),
                    ),
                ),
                _ => (
                    Body::PolicyStateAnswer(bytes),
                    Some(FeatureSet::EMPTY.with(Feature::META_POLICY_STATE).into()),
                ),
            };
            proto::ResponseEnvelope {
                status: RpcStatus::Ok.to_wire(),
                error: None,
                required,
                body: Some(body),
            }
        }
        // a non-OK response carries no body (SEAM-08 §3.28); its ErrorStatus is authoritative (AUZ_* reaches the lb)
        Err((status, e)) => proto::ResponseEnvelope {
            status: status.to_wire(),
            error: Some(e.to_status().into()),
            required: None,
            body: None,
        },
    };
    // SEAM-08 INV-RPC-19: the encoding goes straight into a zeroizing buffer (`encode_to_vec` allocates it once)
    let encoded = Zeroizing::new(resp.encode_to_vec());
    if let Some(b) = resp.body.as_mut() {
        b.wipe_secrets();
    }
    if encoded.len() > bound {
        // our own fault, never sent: the lb would end the session on it. SEAM-18 INV-TEL-10: sizes only
        tracing::error!(
            len = encoded.len(),
            bound,
            "meta: an answer over its kind's frame bound; refused"
        );
        let refused = proto::ResponseEnvelope {
            status: RpcStatus::Internal.to_wire(),
            error: Some(
                NvStxError::builder(err::ERR_INTERNAL)
                    .build()
                    .to_status()
                    .into(),
            ),
            required: None,
            body: None,
        };
        return Zeroizing::new(refused.encode_to_vec());
    }
    encoded
}

/// Answers one META REQUEST on `stream_id` (Q8): [`meta_response`], sent with `END_STREAM`, then wiped. Nothing logs a
/// body.
fn answer_meta<S: Wire>(
    conn: &mut Conn<S>,
    stream_id: u64,
    env: Result<proto::Envelope, prost::DecodeError>,
    host: &dyn MetaServe,
    keys: &ReadyKeys,
) -> bool {
    // SEAM-13 INV-ID-11: (L2b review HIGH 1) a revoked or expired lb reaches no metadata adapter on its established
    // session, inline META during a Dispatch included (O(1), SEAM-13 INV-ID-31)
    if let Err(why) = keys.admitted.check_peer() {
        return send_meta(conn, stream_id, &meta_encode(Err(meta_peer_refusal(why))));
    }
    let body = meta_response(host, env, keys.negotiated, keys.lb_node);
    send_meta(conn, stream_id, &body)
}

/// Sends one encoded META response on `stream_id` with `END_STREAM` and closes our half; `false` when the session
/// ended.
fn send_meta<S: Wire>(conn: &mut Conn<S>, stream_id: u64, body: &[u8]) -> bool {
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
    // send_frame copies into a zeroizing packet; the caller's `body` is a zeroizing buffer, wiped when it drops
    if !conn.send_frame(&h, body) {
        return false;
    }
    conn.session.local_end(stream_id).is_ok()
}

/// What a finished META call hands back to its session: the stream and the encoded response.
type MetaDoneItem = (u64, Zeroizing<Vec<u8>>);

/// The META calls one session has handed to its host and not yet answered: the host serves them concurrently (on the
/// process runtime), and each finished one is queued here and wakes the session thread through `wake`, which
/// [`Conn::recv`] polls beside the socket. Responses go out in the order the calls finish, each on its own stream.
struct MetaInflight {
    tx: std::sync::mpsc::Sender<MetaDoneItem>,
    done: std::sync::mpsc::Receiver<MetaDoneItem>,
    wake: std::os::unix::net::UnixStream,
    waker: Arc<std::os::unix::net::UnixStream>,
    pending: usize,
    /// R4: the exec server's span sink, when this process has one; each call started here writes its META span there
    /// (`exec::spans` "META spans") once the sink is attached.
    #[cfg(feature = "data-path")]
    spans: Option<Arc<crate::exec::spans::ExecSpans>>,
}

/// Where one started META call's response goes. Dropped unsent (the host dropped its `done` without calling it, as a
/// panicking task does while it unwinds), it answers the stream `ERR_INTERNAL`: a client stream never hangs on a call
/// that cannot finish, and the session's count of unanswered calls still goes down (pilot review M2).
struct MetaAnswer {
    to: Option<(
        std::sync::mpsc::Sender<MetaDoneItem>,
        Arc<std::os::unix::net::UnixStream>,
    )>,
    stream_id: u64,
    wire: u32,
}

impl MetaAnswer {
    fn send(mut self, served: Result<Zeroizing<Vec<u8>>, MetaFailure>) {
        let Some((tx, waker)) = self.to.take() else {
            return;
        };
        let encoded = meta_encode(meta_outcome(self.wire, served));
        // a session that ended dropped its receiver: the response is wiped with the failed send
        if tx.send((self.stream_id, encoded)).is_ok() {
            // one pending byte is enough to wake the session; a full pipe already will
            let _ = std::io::Write::write(&mut &*waker, &[1]);
        }
    }
}

impl Drop for MetaAnswer {
    fn drop(&mut self) {
        if self.to.is_some() {
            tracing::error!(
                stream = self.stream_id,
                method = self.wire,
                "storage: a META call ended without an answer; the stream is answered ERR_INTERNAL"
            );
            let unsent = MetaAnswer {
                to: self.to.take(),
                stream_id: self.stream_id,
                wire: self.wire,
            };
            unsent.send(Err(MetaFailure::Failed(
                NvStxError::builder(err::ERR_INTERNAL).build(),
            )));
        }
    }
}

/// How long a stopping session waits for its unanswered META calls (the host's own per-call bound).
const META_DRAIN: Duration = Duration::from_secs(5);

impl MetaInflight {
    fn new() -> std::io::Result<Self> {
        let (wake, waker) = std::os::unix::net::UnixStream::pair()?;
        wake.set_nonblocking(true)?;
        waker.set_nonblocking(true)?;
        let (tx, done) = std::sync::mpsc::channel();
        Ok(Self {
            tx,
            done,
            wake,
            waker: Arc::new(waker),
            pending: 0,
            #[cfg(feature = "data-path")]
            spans: None,
        })
    }

    /// Validates one META request and hands it to `host` (steps 1-3 of [`meta_response`]); a refusal before the host
    /// is answered at once. `false` when the session ended.
    fn start<S: Wire>(
        &mut self,
        conn: &mut Conn<S>,
        stream_id: u64,
        env: Result<proto::Envelope, prost::DecodeError>,
        host: &Arc<dyn MetaServe>,
        keys: &ReadyKeys,
    ) -> bool {
        // R4: the call's span, from the hand-off to the host to its answer (nothing is read while spans are off)
        #[cfg(feature = "data-path")]
        let span = self
            .spans
            .as_ref()
            .filter(|s| s.attached())
            .zip(env.as_ref().ok())
            .map(|(s, e)| (Arc::clone(s), crate::exec::spans::MetaSpan::begin(e)));
        // SEAM-13 INV-ID-11: (L2b review HIGH 1) a revoked or expired lb reaches no metadata adapter on its established
        // session (O(1), SEAM-13 INV-ID-31); answered at once, the host never called
        if let Err(why) = keys.admitted.check_peer() {
            return send_meta(conn, stream_id, &meta_encode(Err(meta_peer_refusal(why))));
        }
        let call = match meta_call(env, keys.negotiated, keys.lb_node) {
            Ok(c) => c,
            Err(refused) => return send_meta(conn, stream_id, &meta_encode(Err(refused))),
        };
        let answer = MetaAnswer {
            to: Some((self.tx.clone(), Arc::clone(&self.waker))),
            stream_id,
            wire: call.wire_method,
        };
        self.pending = self.pending.saturating_add(1);
        Arc::clone(host).spawn_meta(
            call.peer,
            call.method,
            call.body,
            call.budget,
            Box::new(move |served| {
                #[cfg(feature = "data-path")]
                if let Some((sink, span)) = span {
                    span.end(&sink, served.is_ok());
                }
                answer.send(served);
            }),
        );
        true
    }

    /// Sends every finished response (after draining the wake bytes, so a call finishing meanwhile wakes again).
    /// `false` when the session ended.
    fn flush<S: Wire>(&mut self, conn: &mut Conn<S>) -> bool {
        let mut sink = [0u8; 64];
        while matches!(std::io::Read::read(&mut &self.wake, &mut sink), Ok(n) if n > 0) {}
        while let Ok((id, body)) = self.done.try_recv() {
            self.pending = self.pending.saturating_sub(1);
            if !send_meta(conn, id, &body) {
                return false;
            }
        }
        true
    }

    /// Answers the calls still running when the session stops, waiting at most [`META_DRAIN`] in all.
    fn drain<S: Wire>(&mut self, conn: &mut Conn<S>) {
        let until = Instant::now() + META_DRAIN;
        while self.pending > 0 {
            let left = until.saturating_duration_since(Instant::now());
            let Ok((id, body)) = self.done.recv_timeout(left) else {
                tracing::warn!(
                    pending = self.pending,
                    "storage: a stopping session left META calls unanswered"
                );
                return;
            };
            self.pending = self.pending.saturating_sub(1);
            if !send_meta(conn, id, &body) {
                return;
            }
        }
    }
}

/// Sends one terminal `RESPONSE` (END_STREAM) on `stream_id` and closes our half; `false` when the session ended. With
/// the session's `keys`, a revocation applied while the Dispatch ran closes the session here instead (CT-ID-12): a
/// Dispatch that never waited on the lb answers nothing after the apply.
#[cfg(feature = "data-path")]
fn send_terminal<S: Wire>(
    conn: &mut Conn<S>,
    keys: Option<&ReadyKeys>,
    stream_id: u64,
    resp: &proto::ResponseEnvelope,
) -> bool {
    // SEAM-13 INV-ID-11: the answer is the last send of a Dispatch, so it looks at the feed too
    if keys.is_some_and(|k| conn.close_if_revoked(k)) {
        return false;
    }
    // a closed session (SEAM-08 §3.6 rule 12; CT-ID-12's revocation close during the Dispatch) answers nothing more
    if conn.session.phase() == Phase::Closed {
        return false;
    }
    let body = Zeroizing::new(resp.encode_to_vec());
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
    // our half may already be closed when the peer cancelled; the session goes on
    let _ = conn.session.local_end(stream_id);
    conn.session.phase() != Phase::Closed
}

/// D9-4 PILOT: one EXEC request. `validate_envelope` first (a refusal keeps its `ExecError` status, as on the META
/// arm); `ReserveCredits` answers at once; a `Dispatch` runs to its end over [`ConnStream`], one at a time. C2 META
/// requests that arrive meanwhile are answered by `meta` inline (D9-4b).
#[cfg(feature = "data-path")]
fn answer_exec<S: Wire>(
    conn: &mut Conn<S>,
    stream_id: u64,
    env: &proto::Envelope,
    exec: &mut dyn ExecConn,
    meta: Option<&dyn MetaServe>,
    keys: &ReadyKeys,
    stop: &AtomicBool,
) -> bool {
    use nv_stx_rpc::exec::{ExecRequest, validate_envelope};
    // a descriptor rides only on the BindRelayPool packet; any other request's is closed here
    let passed = conn.passed_fd.take();
    // WP-D3-17 L2: storage's own current decision and the lb's of this session, both unexpired now (O(1))
    let expired = keys.admitted.check().err();
    // (CT-ID-12) whether the request's work ran: only then is its answer cut by a revocation applied meanwhile (a
    // refusal, which ran nothing, still goes out as the refusal it is)
    let mut ran = false;
    let resp = match validate_envelope(env, keys.negotiated) {
        Err(e) => {
            let status = e.status();
            tracing::info!(status = status.name(), "exec: envelope refused");
            proto::ResponseEnvelope {
                status: status.to_wire(),
                error: Some(envelope_error(status).to_status().into()),
                required: None,
                body: None,
            }
        }
        // SEAM-13 INV-ID-11: a credit or a Dispatch is refused once either decision expired (fail closed), never served
        // on a decision past its not_after; the lb re-HELLOs with a fresh one, storage's refresh moves its own
        Ok(ExecRequest::ReserveCredits(_) | ExecRequest::Dispatch(..)) if expired.is_some() => {
            exec_expired_answer(expired)
        }
        Ok(ExecRequest::ReserveCredits(r)) => {
            ran = true;
            exec.reserve(env, r)
        }
        // SEAM-13 INV-ID-11: (L2b review HIGH 1) a revoked or expired lb binds no relay pool on its established session;
        // the descriptor its packet carried is closed (dropped) with the refusal, and the session stays on inline windows
        Ok(ExecRequest::BindRelayPool(b)) => match keys.admitted.check_peer() {
            Err(why) => {
                conn.take_fd = false;
                drop(passed);
                exec_expired_answer(Some(why))
            }
            Ok(()) => {
                ran = true;
                conn.bind_relay(b, passed)
            }
        },
        Ok(ExecRequest::Dispatch(d, kind)) => {
            ran = true;
            let mut io = ConnStream {
                conn: &mut *conn,
                id: stream_id,
                stop,
                meta,
                keys,
                pending: std::collections::VecDeque::new(),
                owed: 0,
                unwiped: 0,
            };
            exec.dispatch(env, d, kind, &mut io)
        }
        // SEAM-13 INV-ID-11: a Reconcile can write an Abandoned marker, so it is refused on an expired decision too
        Ok(ExecRequest::Reconcile(_)) if expired.is_some() => exec_expired_answer(expired),
        // SEAM-08 INV-RPC-07: (S1.16) the fence of an uncertain commit, never a replay (exec::reconcile_serve)
        Ok(ExecRequest::Reconcile(r)) => {
            ran = true;
            exec.reconcile(env, r)
        }
        // SEAM-08 INV-RPC-05: ReleaseCredits is not served in the pilot
        Ok(_) => method_unsupported(),
    };
    send_then_answered(
        |r| send_terminal(conn, ran.then_some(keys), stream_id, r),
        exec,
        env,
        &resp,
    )
}

/// The `METHOD_UNSUPPORTED` answer (`ERR_UNSUPPORTED`) of an EXEC method this connection does not serve.
#[cfg(feature = "data-path")]
fn method_unsupported() -> proto::ResponseEnvelope {
    proto::ResponseEnvelope {
        status: RpcStatus::MethodUnsupported.to_wire(),
        error: Some(
            NvStxError::builder(err::ERR_UNSUPPORTED)
                .build()
                .to_status()
                .into(),
        ),
        required: None,
        body: None,
    }
}

/// WP-D3-17 L2: the terminal answer of an exec request refused by [`ExecAdmission::check`]: `FAILED` with SEAM-13's
/// registered `ID_ADMISSION_EXPIRED` (or `ID_TIME_UNTRUSTED` when the clock gave no trusted time), logged at warn with
/// the reason.
#[cfg(feature = "data-path")]
fn exec_expired_answer(why: Option<ExecExpired>) -> proto::ResponseEnvelope {
    let code = why.map_or(IdCode::AdmissionExpired, ExecExpired::code);
    tracing::warn!(
        reason = why.map_or("expired", ExecExpired::reason),
        code = code.as_str(),
        "exec: request refused, an admission decision of this session is past its not_after or there is no trusted time"
    );
    let (status, error) = id_refusal(code);
    proto::ResponseEnvelope {
        status: status.to_wire(),
        error: Some(error.to_status().into()),
        required: None,
        body: None,
    }
}

/// Sends an exec request's terminal answer, then hands it to [`ExecConn::answered`]: a refusal's S1 record follows
/// the answer, never precedes it (SEAM-18 §3.7 "Integrity alarms"; nv-stx3's ruling 4). Gives what `send` gave.
#[cfg(feature = "data-path")]
fn send_then_answered(
    send: impl FnOnce(&proto::ResponseEnvelope) -> bool,
    exec: &mut dyn ExecConn,
    env: &proto::Envelope,
    resp: &proto::ResponseEnvelope,
) -> bool {
    let sent = send(resp);
    exec.answered(env, resp);
    sent
}

/// D9-4 PILOT: one `Dispatch` stream's EVENT frames over the session: each one received returns one event credit to
/// the lb; each one sent spends one of ours, waiting (and reading frames) until the lb grants more. A C2 META REQUEST
/// that opens another stream meanwhile is answered inline by the META host, exactly as the Ready loop answers it
/// (D9-4b: the lb's authentication and authorization of its next request never wait for this one); any other REQUEST
/// is answered `DECLINED_OVERLOAD` (one exec request at a time per session).
#[cfg(feature = "data-path")]
struct ConnStream<'a, S: Wire = SeqpacketSocket> {
    conn: &'a mut Conn<S>,
    id: u64,
    stop: &'a AtomicBool,
    /// The session's META host and keys, for a C2 REQUEST that arrives while this stream is open.
    meta: Option<&'a dyn MetaServe>,
    keys: &'a ReadyKeys,
    /// Events of this stream read while waiting for credit, delivered first.
    pending: std::collections::VecDeque<nv_stx_rpc::proto::exec::StreamEvent>,
    /// Credits for events received and not yet returned (fewer than the session's `credit_batch`).
    owed: u32,
    /// The receive buffer's leading bytes a PUT window's frame left unwiped (the window's own bytes); wiped when the
    /// stream ends (D36 (c), SEAM-09 INV-TR-05).
    unwiped: usize,
}

/// (D36 (c), SEAM-09 INV-TR-05) Zeroes the bytes of every PUT window still held in `pending` (early windows of a PUT
/// that ended before `Accepted`), in place, before they are freed.
#[cfg(feature = "data-path")]
fn wipe_held(pending: &mut std::collections::VecDeque<nv_stx_rpc::proto::exec::StreamEvent>) {
    for ev in pending.iter_mut() {
        if let Some(nv_stx_rpc::proto::exec::stream_event::Event::WindowPosted(w)) = &mut ev.event {
            w.window.as_mut_slice().zeroize();
        }
    }
}

/// A stream's end (served, refused or lost): no held window and no window byte left in the receive buffer outlives it.
#[cfg(feature = "data-path")]
impl<S: Wire> Drop for ConnStream<'_, S> {
    fn drop(&mut self) {
        wipe_held(&mut self.pending);
        if self.unwiped > 0 {
            self.conn.wipe(self.unwiped);
        }
    }
}

/// An event of this stream as [`ConnStream::pump_any`] decoded it: from the connection's buffer (its window a `Vec`
/// copy), or (S6.27) from a pooled packet of its own (its window a `Bytes` slice of that packet).
#[cfg(feature = "data-path")]
enum Held {
    Plain(nv_stx_rpc::proto::exec::StreamEvent),
    Shared(nv_stx_rpc::proto::exec::StreamEventShared),
}

#[cfg(feature = "data-path")]
impl Held {
    fn into_plain(self) -> nv_stx_rpc::proto::exec::StreamEvent {
        match self {
            Self::Plain(e) => e,
            Self::Shared(e) => e.into(),
        }
    }

    fn into_shared(self) -> nv_stx_rpc::proto::exec::StreamEventShared {
        match self {
            Self::Plain(e) => e.into(),
            Self::Shared(e) => e,
        }
    }

    fn is_window(&self) -> bool {
        match self {
            Self::Plain(e) => payload_window(e),
            Self::Shared(e) => matches!(
                e.event,
                Some(nv_stx_rpc::proto::exec::stream_event_shared::Event::WindowPosted(_))
            ),
        }
    }
}

/// Wipes the frame just handled: a pooled packet by dropping it (its buffer is wiped as it goes back, `frame_pool`),
/// any other in the connection's buffer ([`Conn::wipe`]), as before.
#[cfg(feature = "data-path")]
fn wipe_frame<S: Wire>(conn: &mut Conn<S>, n: usize, frame: &mut Option<prost::bytes::Bytes>) {
    if frame.take().is_none() {
        conn.wipe(n);
    }
}

/// The body of the frame just received: the pooled packet's, or the connection buffer's ([`Conn::body`]).
#[cfg(feature = "data-path")]
fn frame_body<'a, S: Wire>(
    conn: &'a Conn<S>,
    frame: Option<&'a prost::bytes::Bytes>,
    n: usize,
) -> &'a [u8] {
    match frame {
        Some(f) => f.get(HEADER_LEN..n).unwrap_or_default(),
        None => conn.body(n),
    }
}

/// A pooled packet's body as a `Bytes` slice of it (empty for a packet shorter than its header).
#[cfg(feature = "data-path")]
fn frame_body_bytes(f: &prost::bytes::Bytes, n: usize) -> prost::bytes::Bytes {
    if HEADER_LEN <= n && n <= f.len() {
        f.slice(HEADER_LEN..n)
    } else {
        prost::bytes::Bytes::new()
    }
}

#[cfg(feature = "data-path")]
impl<S: Wire> ConnStream<'_, S> {
    /// Reads one frame and handles it. `Err` when the session ended; `Ok(Some(ev))` for an event of this stream.
    fn pump(
        &mut self,
    ) -> Result<Option<nv_stx_rpc::proto::exec::StreamEvent>, crate::exec::route_put::StreamClosed>
    {
        self.pump_any(false).map(|e| e.map(Held::into_plain))
    }

    /// [`Self::pump`]; with `owned` (S6.27, [`StreamIo::recv_event_shared`]) the frame is received into a pooled buffer
    /// of its own ([`Conn::recv_owned`]) and an event of this stream is decoded from it as a [`Held::Shared`], its
    /// window a slice of that buffer. Without `owned` (every other read) this is the connection-buffer path as it was.
    fn pump_any(
        &mut self,
        owned: bool,
    ) -> Result<Option<Held>, crate::exec::route_put::StreamClosed> {
        use crate::exec::route_put::StreamClosed;
        let mut frame: Option<prost::bytes::Bytes> = None;
        let (h, n) = loop {
            // SEAM-13 INV-ID-11: (CT-ID-12) a Dispatch waiting on a revoked lb ends with the session
            let got = if owned {
                self.conn.recv_owned(self.stop, &mut frame, Some(self.keys))
            } else {
                self.conn
                    .recv_into(self.stop, None, false, None, Some(Watch::Lb(self.keys)))
            };
            match got {
                Recv::Frame(h, n) => break (h, n),
                // never without a wake descriptor
                Recv::Wake => continue,
                Recv::Closed | Recv::Stop => return Err(StreamClosed),
            }
        };
        let closed = match &frame {
            Some(f) => self
                .conn
                .feed_body(h, f.get(HEADER_LEN..n).unwrap_or_default()),
            None => self.conn.feed(h, n),
        };
        if closed {
            wipe_frame(self.conn, n, &mut frame);
            return Err(StreamClosed);
        }
        let other = h.stream_id();
        let ft = h.frame_type();
        if other == self.id && ft == FrameType::Event {
            let ev = match &frame {
                // S6.27: decoded from the pooled packet itself, so the window is a slice of it (no copy)
                Some(f) => {
                    nv_stx_rpc::proto::exec::StreamEventShared::decode(frame_body_bytes(f, n))
                        .map(Held::Shared)
                }
                None => {
                    nv_stx_rpc::proto::exec::StreamEvent::decode(self.conn.body(n)).map(Held::Plain)
                }
            };
            // a PUT window's bytes (object bytes only, already copied out by the decode) stay until the next frame
            // overwrites them or the connection drops; every other event, and a frame that fails to decode, is wiped.
            // S6.27: a pooled packet is never in the connection's buffer: a window's slices keep it, and it is wiped
            // when the last of them drops (`frame_pool`); any other event's goes back wiped with `frame` here
            if frame.is_none() {
                if ev.as_ref().is_ok_and(Held::is_window) {
                    self.unwiped = self.unwiped.max(n);
                } else {
                    self.conn.wipe(n);
                }
            }
            drop(frame);
            // the event is consumed: its credit goes back to the lb in batches of half the window
            // (`machine::credit_batch`), so the lb always keeps more than half its allowance and a small PUT's events
            // cost no STREAM_CREDIT (SEAM-08 §3.6 rule 9; the bound is unchanged: one credit per event received)
            self.owed = self.owed.saturating_add(1);
            if self.owed >= self.conn.session.credit_batch() {
                let owed = core::mem::take(&mut self.owed);
                if let Ok(a) = self.conn.session.grant_credit(self.id, owed)
                    && self.conn.exec(vec![a])
                {
                    return Err(StreamClosed);
                }
            }
            return ev.map(Some).map_err(|_| StreamClosed);
        }
        if other == self.id && ft == FrameType::Cancel {
            wipe_frame(self.conn, n, &mut frame);
            return Err(StreamClosed);
        }
        let opened = ft == FrameType::Request
            && other != self.id
            && self.conn.session.open_streams().contains(&other);
        // as in the Ready loop: a META REQUEST's envelope is decoded before the wipe
        let env = (opened && self.meta.is_some())
            .then(|| proto::Envelope::decode(frame_body(self.conn, frame.as_ref(), n)));
        wipe_frame(self.conn, n, &mut frame);
        if !opened {
            return Ok(None);
        }
        let what = env
            .as_ref()
            .and_then(|e| e.as_ref().ok())
            .map(|e| (e.service, e.method));
        if let (Some(env), Some(host)) = (env, self.meta)
            && env.as_ref().map_or(true, |e| e.service == service::META)
        {
            return if answer_meta(self.conn, other, env, host, self.keys) {
                Ok(None)
            } else {
                Err(StreamClosed)
            };
        }
        {
            tracing::warn!(
                site = "acceptor.one_exec_per_session",
                err.code = "ERR_RESERVE_EXHAUSTED",
                status = RpcStatus::DeclinedOverload.name(),
                stream = self.id,
                refused = other,
                ?what,
                open = ?self.conn.session.open_streams(),
                "exec: a REQUEST on another stream while a Dispatch stream is open is refused (one exec per session)"
            );
            let busy = proto::ResponseEnvelope {
                status: RpcStatus::DeclinedOverload.to_wire(),
                error: Some(
                    NvStxError::builder(err::ERR_RESERVE_EXHAUSTED)
                        .build()
                        .to_status()
                        .into(),
                ),
                required: None,
                body: None,
            };
            if !send_terminal(self.conn, Some(self.keys), other, &busy) {
                return Err(StreamClosed);
            }
        }
        Ok(None)
    }
}

/// Whether an event is a payload window (`WindowPosted`: object bytes, a CRC and offsets only), the one event whose
/// frame bytes are not wiped per frame, in both directions:
/// - sent (a GET window): it goes out of the connection's reused packet buffer ([`Conn::send_window`]);
/// - received (a PUT window): the receive buffer is not wiped after it, and the next frame overwrites it.
///
/// Every other event's frame is wiped after its send or decode: `Accepted` carries the payload-channel token.
/// Classified by event kind, never by size (the rule agreed with lane nv-stx8 for the lb's receive side). Every buffer
/// is wiped when its connection drops.
/// A GET `WindowPosted` event whose `window` bytes are borrowed (the read lease's), so its frame is sent without a copy
/// ([`Conn::send_window`]).
#[cfg(feature = "data-path")]
#[derive(Clone, Copy, Debug)]
pub(crate) struct WindowRef<'a> {
    pub(crate) seq: u32,
    pub(crate) logical_offset: u64,
    pub(crate) len: u32,
    pub(crate) window: &'a [u8],
    pub(crate) crc32c: u32,
}

#[cfg(feature = "data-path")]
impl WindowRef<'_> {
    /// `StreamEvent.window_posted`'s field number (`exec.proto`).
    const EVENT_FIELD: u32 = 3;

    fn varint_len(v: u64) -> usize {
        // 7 bits per byte; 0 takes one byte
        (64 - (v | 1).leading_zeros() as usize).div_ceil(7)
    }

    fn put_varint(mut v: u64, out: &mut Vec<u8>) {
        while v >= 0x80 {
            out.push((v as u8 & 0x7F) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }

    /// The `WindowPosted` message's own encoded length, as prost writes it: proto3 omits a field at its default (0 or
    /// empty); every key here (fields 1-5, field 3 of `StreamEvent`) is one byte.
    fn message_len(&self) -> usize {
        let v = |x: u64| if x == 0 { 0 } else { 1 + Self::varint_len(x) };
        let n = self.window.len();
        v(u64::from(self.seq))
            + v(self.logical_offset)
            + v(u64::from(self.len))
            + if n == 0 {
                0
            } else {
                1 + Self::varint_len(n as u64) + n
            }
            + v(u64::from(self.crc32c))
    }

    /// The frame body's length: the `StreamEvent` holding this window (the frame header's `body_len`).
    pub(crate) fn body_len(&self) -> usize {
        let m = self.message_len();
        1 + Self::varint_len(m as u64) + m
    }

    /// Appends the body's bytes except the window's own to `out`: everything before them (the oneof key and length,
    /// fields 1-3, field 4's key and length), then the `crc32c` field. Returns where the window's bytes go (the length of
    /// `out` after the head), so `out[..at] ‖ window ‖ out[at..]` is prost's `encode` of the event.
    fn encode_around(&self, out: &mut Vec<u8>) -> usize {
        let key = |field: u32, wire: u32| (field << 3 | wire) as u8;
        out.push(key(Self::EVENT_FIELD, 2));
        Self::put_varint(self.message_len() as u64, out);
        for (field, x) in [
            (1, u64::from(self.seq)),
            (2, self.logical_offset),
            (3, u64::from(self.len)),
        ] {
            if x != 0 {
                out.push(key(field, 0));
                Self::put_varint(x, out);
            }
        }
        if !self.window.is_empty() {
            out.push(key(4, 2));
            Self::put_varint(self.window.len() as u64, out);
        }
        let at = out.len();
        if self.crc32c != 0 {
            out.push(key(5, 0));
            Self::put_varint(u64::from(self.crc32c), out);
        }
        at
    }
}

#[cfg(feature = "data-path")]
fn payload_window(ev: &nv_stx_rpc::proto::exec::StreamEvent) -> bool {
    matches!(
        ev.event,
        Some(nv_stx_rpc::proto::exec::stream_event::Event::WindowPosted(
            _
        ))
    )
}

#[cfg(feature = "data-path")]
impl<S: Wire> crate::exec::route_put::StreamIo for ConnStream<'_, S> {
    fn send_failed_short(&self) -> bool {
        self.conn.send_short.get()
    }

    fn recv_event(
        &mut self,
    ) -> Result<nv_stx_rpc::proto::exec::StreamEvent, crate::exec::route_put::StreamClosed> {
        if let Some(ev) = self.pending.pop_front() {
            return Ok(ev);
        }
        loop {
            if let Some(ev) = self.pump()? {
                return Ok(ev);
            }
        }
    }

    // S6.27 (`put_zero_copy`): each frame into a pooled buffer of its own, the window decoded as a slice of it. An event
    // already held (an early window the session read meanwhile) was decoded as before and is converted, uncopied.
    fn recv_event_shared(
        &mut self,
    ) -> Result<nv_stx_rpc::proto::exec::StreamEventShared, crate::exec::route_put::StreamClosed>
    {
        if let Some(ev) = self.pending.pop_front() {
            return Ok(ev.into());
        }
        loop {
            if let Some(ev) = self.pump_any(true)? {
                return Ok(ev.into_shared());
            }
        }
    }

    fn held_windows(&self) -> Vec<u32> {
        self.pending
            .iter()
            .filter_map(|ev| match &ev.event {
                Some(nv_stx_rpc::proto::exec::stream_event::Event::WindowPosted(w)) => Some(w.seq),
                _ => None,
            })
            .collect()
    }

    fn keepalive(&mut self, slice: Duration) -> Result<(), crate::exec::route_put::StreamClosed> {
        use crate::exec::route_put::StreamClosed;
        let end = Instant::now() + slice;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(());
            }
            // SEAM-13 INV-ID-11: (CT-ID-12) every slice of the wait looks at the feed's revocation of the lb
            if self.conn.close_if_revoked(self.keys) {
                return Err(StreamClosed);
            }
            // the timer first: it sends the PING that keeps our own view of the lb fresh, and closes on a silent lb
            let now = self.conn.now();
            let timer = self.conn.session.poll(now);
            if self.conn.exec(timer) {
                return Err(StreamClosed);
            }
            let ms = i64::try_from(left.as_millis())
                .unwrap_or(POLL_SLICE_MS)
                .clamp(1, POLL_SLICE_MS);
            match self.conn.sock.ready(ms) {
                // one frame: a PING is answered by the machine; an EVENT of this stream waits in `pending`
                Ok(true) => {
                    if let Some(ev) = self.pump()? {
                        self.pending.push_back(ev);
                    }
                }
                Ok(false) => {}
                Err(_) => return Err(StreamClosed),
            }
        }
    }

    fn send_event(&mut self, ev: nv_stx_rpc::proto::exec::StreamEvent) -> bool {
        // SEAM-13 INV-ID-11: (CT-ID-12) a Dispatch that never waits on the lb still sends nothing after the apply
        if self.conn.close_if_revoked(self.keys) {
            return false;
        }
        // an inline window goes out in place; a relay post (operator q44 R-E: `window` is the 12-byte slot reference,
        // `len` the slot's bytes) is encoded as built, never with `len` recomputed from the reference
        if let Some(nv_stx_rpc::proto::exec::stream_event::Event::WindowPosted(w)) = &ev.event
            && usize::try_from(w.len).ok() == Some(w.window.len())
        {
            return self.send_window(w.seq, w.logical_offset, &w.window, w.crc32c);
        }
        let body = ev.encode_to_vec();
        // send_frame logs its own failure
        self.event_header(body.len())
            .is_some_and(|h| self.conn.send_frame(&h, &body))
    }

    fn send_window(&mut self, seq: u32, logical_offset: u64, window: &[u8], crc32c: u32) -> bool {
        let w = WindowRef {
            seq,
            logical_offset,
            len: u32::try_from(window.len()).unwrap_or(u32::MAX),
            window,
            crc32c,
        };
        // send_window logs its own failure
        self.event_header(w.body_len())
            .is_some_and(|h| self.conn.send_window(&h, &w))
    }

    fn max_window(&self) -> usize {
        self.conn.window_cap()
    }

    fn relay(&self) -> Option<&nv_stx_transport::local_ipc::relay::RelayPool> {
        self.conn.relay.as_deref()
    }

    fn relay_slots(&self) -> Option<nv_stx_kernel::resources::buffers::HostPool> {
        self.conn.relay_slots.clone()
    }

    fn try_recv_event(
        &mut self,
    ) -> Result<Option<nv_stx_rpc::proto::exec::StreamEvent>, crate::exec::route_put::StreamClosed>
    {
        use crate::exec::route_put::StreamClosed;
        if let Some(ev) = self.pending.pop_front() {
            return Ok(Some(ev));
        }
        // one frame if the socket has one now; a PING is answered by the machine and yields no event
        match self.conn.sock.ready(0) {
            Ok(true) => self.pump(),
            Ok(false) => Ok(None),
            Err(_) => Err(StreamClosed),
        }
    }
}

#[cfg(feature = "data-path")]
impl<S: Wire> Conn<S> {
    /// (operator q44 R-E) `BindRelayPool`: takes `fd`, the descriptor its packet carried, as the session's GET relay
    /// pool of `b.slots` slots (`RelayPool::adopt` checks it is a regular file sealed against shrink, grow and seal
    /// changes and not against writes, of exactly that size). Once per session: OK with no body, or a refusal that
    /// closes the descriptor and leaves every GET of the session on inline windows. Reads take no descriptor after it.
    fn bind_relay(
        &mut self,
        b: &nv_stx_rpc::proto::exec::BindRelayPool,
        fd: Option<std::os::fd::OwnedFd>,
    ) -> proto::ResponseEnvelope {
        use nv_stx_transport::local_ipc::relay::RelayPool;
        self.take_fd = false;
        let refused = |why: &str| {
            tracing::warn!(
                why,
                "exec: BindRelayPool refused; the session stays on inline windows"
            );
            proto::ResponseEnvelope {
                status: RpcStatus::TransportUnavailable.to_wire(),
                error: Some(
                    NvStxError::builder(err::ERR_UNSUPPORTED)
                        .build()
                        .to_status()
                        .into(),
                ),
                required: None,
                body: None,
            }
        };
        if self.relay.is_some() {
            return refused("a second bind");
        }
        let Some(fd) = fd else {
            return refused("no descriptor on the packet");
        };
        let slots = usize::try_from(b.slots).unwrap_or(usize::MAX);
        // the slot-size knob: the bind names the pool's slot size (validated against RELAY_SLOT_SIZES), and adopt checks
        // the descriptor is exactly slots × that size
        let slot_size = usize::try_from(b.slot_size).unwrap_or(usize::MAX);
        match RelayPool::adopt(fd, slots, slot_size) {
            Ok(p) => {
                tracing::info!(
                    slots = p.slots(),
                    slot_size = p.slot_size(),
                    "exec: relay pool bound"
                );
                let p = std::sync::Arc::new(p);
                // R-E read-into-slot: one kernel ledger over the session's slots, only when a slot is the engine's
                // read window (1 MiB), so every whole-object read fits one slot. A session with a ledger reads into
                // its slots and never copies (a handed-off slot refuses `RelayPool::write`); one without it copies
                // every relayed GET as before
                let read_window =
                    usize::try_from(nv_stx_encoded_store::store::MAX_READ_WINDOW).ok();
                if read_window == Some(p.slot_size()) {
                    match nv_stx_kernel::resources::buffers::HostPool::over_slots(
                        p.slot_memory(),
                        nv_stx_kernel::resources::buffers::Reuse::SameNamespace,
                    ) {
                        Ok(slots) => self.relay_slots = Some(slots),
                        Err(e) => {
                            tracing::warn!(err = ?e, "exec: no slot ledger over the relay pool; relayed GETs copy")
                        }
                    }
                }
                self.relay = Some(p);
                proto::ResponseEnvelope {
                    status: RpcStatus::Ok.to_wire(),
                    error: None,
                    required: None,
                    body: None,
                }
            }
            Err(e) => refused(&e.to_string()),
        }
    }

    /// The most window bytes one GET `WindowPosted` frame can carry on this connection ([`window_cap_of`]).
    fn window_cap(&self) -> usize {
        window_cap_of(
            usize::try_from(self.session.decode_limits().body_bound()).unwrap_or(0),
            self.send_cap,
        )
    }
}

#[cfg(feature = "data-path")]
impl<S: Wire> ConnStream<'_, S> {
    /// Waits for the stream's event credit (serving the session meanwhile), then the `EVENT` frame header for a body of
    /// `len` bytes. `None` (logged) when the stream or the session ended, or the frame is outside the session's limits.
    fn event_header(&mut self, len: usize) -> Option<FrameHeader> {
        let Ok(len) = u32::try_from(len) else {
            return None;
        };
        loop {
            match self.conn.session.send_event(self.id) {
                Ok(()) => break,
                Err(nv_stx_rpc::machine::LocalError::NoCredit) => match self.pump() {
                    Ok(Some(ev)) => self.pending.push_back(ev),
                    Ok(None) => {}
                    Err(_) => {
                        // the caller answers the stream FAILED; say which step ended it (it logs nothing itself)
                        tracing::warn!(
                            stream = self.id,
                            "storage: the stream or session ended while an event waited for credit"
                        );
                        return None;
                    }
                },
                Err(e) => {
                    tracing::warn!(stream = self.id, error = ?e, "storage: the session refused an event send");
                    return None;
                }
            }
        }
        let h = FrameHeader::new(
            FrameType::Event,
            0,
            self.id,
            len,
            self.conn.session.decode_limits(),
        );
        if h.is_err() {
            tracing::warn!(
                stream = self.id,
                len,
                "storage: an event frame outside the session's limits"
            );
        }
        h.ok()
    }
}

/// The Ready loop (plan §3 steps 7-8).
#[cfg_attr(not(feature = "data-path"), allow(unused_mut, unused_variables))]
fn serve<S: Wire>(
    conn: &mut Conn<S>,
    ctx: &ProcessCtx,
    keys: &ReadyKeys,
    mut exec: ExecArm<'_>,
    stop: &AtomicBool,
) {
    // D37: with a META host, this session's META calls are served concurrently; without the wake pair (a refused
    // socketpair) they are answered one at a time on this thread, as before
    let mut inflight = ctx.meta.as_ref().and_then(|_| {
        MetaInflight::new()
            .map_err(|e| {
                tracing::warn!(error = %e, "storage: META calls of this session are served one at a time");
            })
            .ok()
    });
    // R4: this session's META spans go to the exec server's span sink
    #[cfg(feature = "data-path")]
    if let Some(q) = inflight.as_mut() {
        q.spans = ctx.exec.as_ref().and_then(|e| e.spans());
    }
    loop {
        let wake = inflight.as_ref().map(|q| q.wake.as_fd());
        // SEAM-13 INV-ID-11: (CT-ID-12) the wait closes the session once the feed revokes the lb's decision
        match conn.recv_or_wake(stop, wake, Some(keys)) {
            Recv::Closed => return,
            Recv::Wake => {
                if inflight.as_mut().is_some_and(|q| !q.flush(conn)) {
                    return;
                }
            }
            Recv::Stop => {
                // the META calls still running are answered first; then GOAWAY, and close
                if let Some(q) = inflight.as_mut() {
                    q.drain(conn);
                }
                let now = conn.now();
                let goaway = conn.session.start_drain(GoAwayReason::Drain, now);
                let _ = conn.exec(goaway);
                return;
            }
            Recv::Frame(h, n) => {
                if conn.feed(h, n) {
                    conn.wipe(n);
                    return;
                }
                let id = h.stream_id();
                // a REQUEST the machine accepted opened a stream; one it ignored (after our GOAWAY) did not (M1)
                let opened = h.frame_type() == FrameType::Request
                    && conn.session.open_streams().contains(&id);
                // Q8 M1: with a META host (or, D9-4, an exec server), the envelope is decoded before the wipe
                let decode = ctx.meta.is_some() || exec.is_some();
                let env = (opened && decode).then(|| proto::Envelope::decode(conn.body(n)));
                conn.wipe(n);
                if !opened {
                    continue;
                }
                let answered = match (env, ctx.meta.as_deref()) {
                    // Q8 (XO ruling, 5 November 2026: one self-contained arm): C2 META, or an envelope that does not
                    // decode (21), goes to the adapter host
                    (Some(env), Some(host))
                        if env.as_ref().map_or(true, |e| e.service == service::META) =>
                    {
                        match (inflight.as_mut(), ctx.meta.as_ref()) {
                            (Some(q), Some(shared)) => q.start(conn, id, env, shared, keys),
                            _ => answer_meta(conn, id, env, host, keys),
                        }
                    }
                    // D9-4 PILOT: EXEC, when this process has an exec server
                    #[cfg(feature = "data-path")]
                    (Some(Ok(env)), _) if env.service == service::EXEC && exec.is_some() => {
                        match exec.as_deref_mut() {
                            Some(e) => {
                                answer_exec(conn, id, &env, e, ctx.meta.as_deref(), keys, stop)
                            }
                            None => answer_unsupported(conn, id),
                        }
                    }
                    // S4.32 S2 (SEAM-08 §3.1 C4): PEER on this session, a verified lb's, is refused before any parsing
                    (Some(Ok(env)), _) if env.service == service::PEER => {
                        answer_peer_on_lb(conn, id)
                    }
                    // every other service is unchanged, and so is every build without a host
                    _ => answer_unsupported(conn, id),
                };
                if !answered {
                    return;
                }
            }
        }
    }
}

// P3a: the product identity and the lb checks on it, at an injected clock (P3b-2 S5: the crash replay's tests borrow
// its product admission)
#[cfg(test)]
pub(crate) mod product_tests;

// S6.27 (`put_zero_copy`): each shared PUT window's frame in a receive buffer of its own (`StreamIo::recv_event_shared`)
#[cfg(feature = "data-path")]
mod frame_pool;

// S5.6-3a slice 1a: the TCP `storage.rpc` listener (SEAM-12 0x0020) over `tls.service` mTLS
pub(crate) mod tcp;

// S5.6-3a-R1: the per-role session budgets (lb pool, C4 peer budget)
pub(crate) mod session_budget;

// S4.32 slice S4: the Storage-role HELLO admission and the C4 session (target side), and the initiator's dial
#[cfg(feature = "data-path")]
pub(crate) mod peer_dial;
#[cfg(feature = "data-path")]
pub(crate) mod storage_peer;
// S4.32 S5 prerequisite (S5.6 3a-R2): the admitted C4 peer set, fed from the 0x22 record, and close on leave
#[cfg(feature = "data-path")]
pub(crate) mod peer_admitted;

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "bed-file-identity")]
    const ME: u32 = 1001;
    /// The Linux default `/proc/sys/kernel/overflowuid`.
    #[cfg(feature = "bed-file-identity")]
    const OVERFLOW: u32 = 65_534;

    #[cfg(feature = "bed-file-identity")]
    fn cred(uid: u32, pid: i32) -> PeerCred {
        PeerCred { pid, uid, gid: 7 }
    }

    /// A simulated view of this process's ids (the test seam; product code takes its view from `proc_ids::current`).
    #[cfg(feature = "bed-file-identity")]
    const fn ids(euid: u32, overflow: u32) -> ProcessIds {
        ProcessIds { euid, overflow }
    }

    // S1.23 P3b: the same-uid rule exists only in a bed build; a product build's rule is `product_tests`'
    // `the_product_peer_rule_admits_the_lb_account_only`
    #[cfg(feature = "bed-file-identity")]
    #[test]
    fn the_peer_must_run_as_storages_own_uid() {
        // PRESERVE: storage's own, mapped uid; its pid as u32
        assert_eq!(
            admit_peer(ids(ME, OVERFLOW), cred(ME, 4242), PeerRule::SameUid),
            Ok(4242)
        );
        // DENY: another uid (root included), whatever its gid or pid
        for uid in [0, ME + 1, OVERFLOW, u32::MAX] {
            assert_eq!(
                admit_peer(ids(ME, OVERFLOW), cred(uid, 4242), PeerRule::SameUid),
                Err(PeerRefusal::OtherUid)
            );
        }
        // DENY: a pid that does not convert
        assert_eq!(
            admit_peer(ids(ME, OVERFLOW), cred(ME, -1), PeerRule::SameUid),
            Err(PeerRefusal::BadPid)
        );
    }

    #[cfg(feature = "bed-file-identity")]
    #[test]
    fn an_unmapped_storage_admits_no_peer() {
        // DENY: storage's own uid is the overflow uid (an unmapped user namespace), so an unmapped peer, root's
        // included, reads as the same uid: refused even though peer uid == own uid
        assert_eq!(
            admit_peer(
                ids(OVERFLOW, OVERFLOW),
                cred(OVERFLOW, 4242),
                PeerRule::SameUid
            ),
            Err(PeerRefusal::Unmapped)
        );
        // PRESERVE pair: the same peer and pid with a mapped uid view
        assert_eq!(
            admit_peer(ids(ME, OVERFLOW), cred(ME, 4242), PeerRule::SameUid),
            Ok(4242)
        );
    }

    #[test]
    fn storages_offer_is_the_agreed_one() {
        // DENY: with no META host, nv-stx8's agreement (plan §7): CORE_V1 required; local-owned and permit-sha256
        // supported; no bit 15
        let o = local_hello(false).expect("offer");
        assert_eq!(o.offer.required(), FeatureSet::EMPTY.with(Feature::CORE_V1));
        let s = o.offer.supported();
        assert!(s.contains(Feature::CORE_V1));
        assert!(s.contains(Feature::TRANSPORT_LOCAL_OWNED));
        assert!(s.contains(Feature::PERMIT_SHA256));
        // §3.3: the continued Complete part list is supported, never required
        assert!(s.contains(Feature::EXEC_COMPLETE_CONTINUATION));
        // S4.6 Object Lock slice 2: bit 23 (lock-enabled create, bucket ops 8/9) is supported, never required
        assert!(s.contains(Feature::EXEC_OBJECT_LOCK_CONFIG));
        // S4.7 folder ACL slice B: bit 25 (the PutTarget head pin) is supported, never required
        assert!(s.contains(Feature::EXEC_PUT_PIN));
        // S3 If-None-Match: bit 26 (PutTarget field 11, CompleteTarget field 9) is supported, never required
        assert!(s.contains(Feature::EXEC_PUT_IF_NONE_MATCH));
        // S1.16 (G4 PR-1): bit 11 (EXEC 4 Reconcile, served by exec::reconcile_serve) in a data-path build, never required
        assert_eq!(
            s.contains(Feature::RECONCILE_FENCE),
            cfg!(feature = "data-path")
        );
        // S1.16 (G4 PR-2): bit 27 (the permit-gated Complete) wherever bit 11 is offered, never required
        assert_eq!(
            s.contains(Feature::EXEC_COMPLETE_PERMIT),
            cfg!(feature = "data-path")
        );
        assert!(!s.contains(Feature::META_POLICY_STATE));
        assert!(!s.contains(Feature::META_LIST_VERSIONS));
        assert!(!s.contains(Feature::META_RESOLVE_PIN));
        assert_eq!(o.role, ServiceRole::Storage);
        // PRESERVE (Q8): with a META host, bits 15, 21 (the versions-mode ListObjects the host answers) and (S4.7
        // task 3) 24 (the ResolveRead pin) are supported and still never required; nothing else changes
        let m = local_hello(true).expect("offer");
        assert!(m.offer.supported().contains(Feature::META_POLICY_STATE));
        assert_eq!(m.offer.required(), FeatureSet::EMPTY.with(Feature::CORE_V1));
        assert_eq!(
            m.offer.supported(),
            s.with(Feature::META_POLICY_STATE)
                .with(Feature::META_LIST_VERSIONS)
                .with(Feature::META_RESOLVE_PIN),
            "bits 15, 21 and 24 are the only difference"
        );
        assert_eq!(m.role, ServiceRole::Storage);
        // S4.20 slice 1: DENY a META host without meter ports never offers bit 14 (above); ALLOW one with them offers
        // it, supported and never required, and nothing else changes; DENY no META host offers it even when asked
        assert!(!m.offer.supported().contains(Feature::META_METER_CHECKPOINT));
        let metered = local_hello_for(true, true, relay_offered()).expect("offer");
        assert_eq!(
            metered.offer.supported(),
            m.offer.supported().with(Feature::META_METER_CHECKPOINT),
            "bit 14 is the only difference"
        );
        assert_eq!(
            metered.offer.required(),
            FeatureSet::EMPTY.with(Feature::CORE_V1)
        );
        let no_host = local_hello_for(false, true, relay_offered()).expect("offer");
        assert!(
            !no_host
                .offer
                .supported()
                .contains(Feature::META_METER_CHECKPOINT)
        );
    }

    /// One recorded call: the peer, the method, the body and the budget.
    type Call = (ServiceInstanceRef, u16, Vec<u8>, Duration);

    /// A META host that records what it was asked and answers `answer` (a pure stand-in for the adapter).
    struct Recorder {
        answer: Result<Vec<u8>, NvStxError>,
        calls: std::sync::Mutex<Vec<Call>>,
        unsupported: bool,
    }

    impl Recorder {
        fn ok(bytes: &[u8]) -> Self {
            Self {
                answer: Ok(bytes.to_vec()),
                calls: std::sync::Mutex::new(Vec::new()),
                unsupported: false,
            }
        }
        fn failing(code: nv_stx_errors::ErrorCode) -> Self {
            Self {
                answer: Err(NvStxError::builder(code).build()),
                calls: std::sync::Mutex::new(Vec::new()),
                unsupported: false,
            }
        }
        fn calls(&self) -> usize {
            self.calls.lock().map(|c| c.len()).unwrap_or(usize::MAX)
        }
    }

    impl MetaServe for Recorder {
        fn serve_meta(
            &self,
            peer: &ServiceInstanceRef,
            method: u16,
            body: &[u8],
            budget: Duration,
        ) -> Result<Zeroizing<Vec<u8>>, MetaFailure> {
            if let Ok(mut c) = self.calls.lock() {
                c.push((*peer, method, body.to_vec(), budget));
            }
            if self.unsupported {
                return Err(MetaFailure::MethodUnsupported);
            }
            match &self.answer {
                Ok(b) => Ok(Zeroizing::new(b.clone())),
                Err(e) => Err(MetaFailure::Failed(NvStxError::builder(e.code()).build())),
            }
        }
    }

    /// A valid META envelope for `method` with `body` in its member (nv-stx-rpc's meta tests' shape).
    fn envelope(method: u32, body: Vec<u8>) -> proto::Envelope {
        use proto::envelope::Body;
        let all = FeatureSet::EMPTY
            .with(Feature::CORE_V1)
            .with(Feature::META_POLICY_STATE);
        proto::Envelope {
            service: service::META,
            method,
            required: Some(if method == meta::method::READ_POLICY_STATE {
                all.into()
            } else {
                FeatureSet::EMPTY.with(Feature::CORE_V1).into()
            }),
            ids: Some(proto::RequestIds {
                request_id: vec![0x44; 16],
                route_attempt: 1,
                delegation_depth: 1,
                commit_id: vec![],
            }),
            scope: Some(proto::EnvelopeScope {
                tenant: vec![0x11; 16],
                namespace: vec![0x22; 16],
                profile_id: vec![0x33; 16],
                profile_version: 1,
                policy_generation: 4,
                namespace_epoch: 2,
                storage_format_version: 1,
            }),
            budget_ms: 2_000,
            trace: vec![0x77; 32],
            config_generation: 7,
            ext: vec![],
            body: Some(match method {
                meta::method::RESOLVE_READ => Body::ResolveRead(body),
                meta::method::LOOKUP_CREDENTIAL => Body::LookupCredential(body),
                meta::method::LIST_OBJECTS => Body::ListObjects(body),
                meta::method::LIST_BUCKETS => Body::ListBuckets(body),
                meta::method::LIST_UPLOADS => Body::ListUploads(body),
                meta::method::LIST_PARTS => Body::ListParts(body),
                _ => Body::ReadPolicyState(body),
            }),
        }
    }

    fn negotiated() -> FeatureSet {
        FeatureSet::EMPTY
            .with(Feature::CORE_V1)
            .with(Feature::TRANSPORT_LOCAL_OWNED)
            .with(Feature::PERMIT_SHA256)
            .with(Feature::META_POLICY_STATE)
    }

    fn node(b: u8) -> NodeId {
        NodeId::from_bytes([b; 16]).expect("node")
    }

    fn decode(bytes: &[u8]) -> proto::ResponseEnvelope {
        proto::ResponseEnvelope::decode(bytes).expect("a ResponseEnvelope")
    }

    /// The `ErrorStatus` code's registered name (an independent table: `ErrorCode::name`).
    fn code_of(r: &proto::ResponseEnvelope) -> String {
        r.error
            .as_ref()
            .and_then(|e| nv_stx_errors::ErrorCode::from_wire(e.code))
            .and_then(nv_stx_errors::ErrorCode::name)
            .unwrap_or_default()
            .to_owned()
    }

    #[test]
    fn an_ok_meta_answer_carries_its_methods_member_for_the_decisions_lb_node() {
        use proto::response_envelope::Body;
        for (method, want) in [
            (meta::method::RESOLVE_READ, "plan"),
            (meta::method::LOOKUP_CREDENTIAL, "cred"),
            (meta::method::READ_POLICY_STATE, "state"),
            (meta::method::LIST_OBJECTS, "page"),
            (meta::method::LIST_BUCKETS, "buckets"),
            (meta::method::LIST_UPLOADS, "uploads"),
            (meta::method::LIST_PARTS, "parts"),
        ] {
            let host = Recorder::ok(want.as_bytes());
            let r = decode(&meta_response(
                &host,
                Ok(envelope(method, b"request".to_vec())),
                negotiated(),
                node(0x4C),
            ));
            // PRESERVE: OK, no error, the method's own member with the host's bytes
            assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{method}");
            assert!(r.error.is_none());
            let got = match (method, r.body.as_ref()) {
                (meta::method::RESOLVE_READ, Some(Body::LbReadPlan(b)))
                | (meta::method::LOOKUP_CREDENTIAL, Some(Body::CredentialAnswer(b)))
                | (meta::method::READ_POLICY_STATE, Some(Body::PolicyStateAnswer(b)))
                | (meta::method::LIST_OBJECTS, Some(Body::ListObjectsAnswer(b)))
                | (meta::method::LIST_BUCKETS, Some(Body::ListBucketsAnswer(b)))
                | (meta::method::LIST_UPLOADS, Some(Body::ListUploadsAnswer(b)))
                | (meta::method::LIST_PARTS, Some(Body::ListPartsAnswer(b))) => b.clone(),
                (m, other) => panic!("method {m}: {other:?}"),
            };
            assert_eq!(got, want.as_bytes());
            // the peer is (the verified decision's lb node, Lb); the body and budget pass through unchanged
            let calls = host.calls.lock().expect("calls");
            assert_eq!(calls.len(), 1);
            let (peer, m, body, budget) = calls.first().expect("one call");
            assert_eq!(
                *peer,
                ServiceInstanceRef {
                    node: node(0x4C),
                    role: ServiceRole::Lb
                }
            );
            assert_eq!(u32::from(*m), method);
            assert_eq!(body.as_slice(), b"request");
            assert_eq!(*budget, Duration::from_millis(2_000));
        }
    }

    /// S4.21 5b-2: META 15 `OwnMeterProducer` reaches the host for the verified decision's lb node with its (empty)
    /// body, and its answer goes out in its own member under bit 14.
    /// - ALLOW: no scope, bit 14 negotiated and required, zero body bytes: OK, `OwnMeterProducerAnswer`, `required` =
    ///   bit 14, the host called once for `(lb node, Lb)`.
    /// - DENY (host never called): a scope present; bit 14 not negotiated.
    #[test]
    fn s421_own_meter_producer_reaches_the_host_unscoped_under_bit_14() {
        use proto::envelope::Body as Req;
        use proto::response_envelope::Body;
        let with14 = negotiated().with(Feature::META_METER_CHECKPOINT);
        let own = |scoped: bool| {
            let mut e = envelope(meta::method::OWN_METER_PRODUCER, Vec::new());
            e.body = Some(Req::OwnMeterProducer(Vec::new()));
            e.required = Some(
                FeatureSet::EMPTY
                    .with(Feature::CORE_V1)
                    .with(Feature::META_METER_CHECKPOINT)
                    .into(),
            );
            if !scoped {
                e.scope = None;
            }
            e
        };
        let host = Recorder::ok(b"producer");
        let r = decode(&meta_response(&host, Ok(own(false)), with14, node(0x4C)));
        assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{r:?}");
        assert!(matches!(&r.body, Some(Body::OwnMeterProducerAnswer(b)) if b == b"producer"));
        assert_eq!(
            r.required.map(FeatureSet::from),
            Some(FeatureSet::EMPTY.with(Feature::META_METER_CHECKPOINT))
        );
        {
            let calls = host.calls.lock().expect("calls");
            assert_eq!(calls.len(), 1);
            let (peer, m, body, _) = calls.first().expect("one call");
            assert_eq!(
                *peer,
                ServiceInstanceRef {
                    node: node(0x4C),
                    role: ServiceRole::Lb
                }
            );
            assert_eq!(u32::from(*m), meta::method::OWN_METER_PRODUCER);
            assert!(body.is_empty());
        }
        // DENY: a scope, or no bit 14: refused before the host
        for (what, env, neg) in [
            ("a scope", own(true), with14),
            ("no bit 14 negotiated", own(false), negotiated()),
        ] {
            let r = decode(&meta_response(&host, Ok(env), neg, node(0x4C)));
            assert_ne!(r.status, RpcStatus::Ok.to_wire(), "{what}");
            assert!(r.body.is_none(), "{what}");
        }
        assert_eq!(host.calls.lock().expect("calls").len(), 1, "never called");
    }

    #[test]
    fn s623_m5a_the_membership_read_is_served_unscoped_and_an_empty_answer_is_no_record() {
        use proto::response_envelope::Body;
        let read = |scoped: bool| {
            let mut e = envelope(meta::method::READ_CLUSTER_MEMBERSHIP, Vec::new());
            e.body = Some(proto::envelope::Body::ReadClusterMembership(vec![0x22; 2]));
            if !scoped {
                e.scope = None;
            }
            e
        };
        // PRESERVE: no scope reaches the host; its bytes (and its empty answer: no record) come back in the member
        for want in [&b"members"[..], &b""[..]] {
            let host = Recorder::ok(want);
            let r = decode(&meta_response(
                &host,
                Ok(read(false)),
                negotiated(),
                node(0x4C),
            ));
            assert_eq!(r.status, RpcStatus::Ok.to_wire());
            assert!(
                matches!(r.body.as_ref(), Some(Body::ClusterMembership(b)) if b.as_slice() == want),
                "{:?}",
                r.body
            );
            assert_eq!(host.calls(), 1);
        }
        // DENY: a scoped membership read is refused before the host is called
        let host = Recorder::ok(b"members");
        let r = decode(&meta_response(
            &host,
            Ok(read(true)),
            negotiated(),
            node(0x4C),
        ));
        assert_ne!(r.status, RpcStatus::Ok.to_wire());
        assert!(r.body.is_none());
        assert_eq!(host.calls(), 0);
    }

    /// S4.7 (SEAM-08 §3.3, shape (B)): storage holds each META answer to its kind's frame bound before it sends it, as
    /// the lb holds it on receive. ALLOW: a `PolicyStateAnswer` of the 87,903-byte worst case and one whose response
    /// is exactly 128 KiB; another kind at 64 KiB. DENY: a `PolicyStateAnswer` response of 128 KiB + 1, and another
    /// kind's (`ListObjects`) of 64 KiB + 1: each becomes an `INTERNAL` refusal with no body, never sent oversized.
    #[test]
    fn a_meta_answer_over_its_kinds_frame_bound_is_refused_not_sent() {
        let max = |b: u32| usize::try_from(b).unwrap();
        let (psa, frame_max) = (
            max(nv_stx_rpc::exec::POLICY_STATE_BODY_MAX),
            max(nv_stx_rpc::exec::FRAME_BODY_MAX),
        );
        let encode = |method: u32, n: usize| {
            meta_encode(Ok((method, Zeroizing::new(vec![0x5A; n])))).to_vec()
        };
        // the answer length whose response is exactly `len` bytes
        let exactly = |method: u32, len: usize| {
            (len - 16..len)
                .find(|n| encode(method, *n).len() == len)
                .expect("an answer of that response length")
        };
        let rps = meta::method::READ_POLICY_STATE;
        let list = meta::method::LIST_OBJECTS;
        let refused = |r: &proto::ResponseEnvelope| {
            r.status == RpcStatus::Internal.to_wire() && r.body.is_none() && r.error.is_some()
        };
        for (what, method, n) in [
            ("worst-case policy state", rps, 87_903),
            ("policy state at 128 KiB", rps, exactly(rps, psa)),
            ("list at 64 KiB", list, exactly(list, frame_max)),
        ] {
            let r = decode(&encode(method, n));
            assert_eq!(r.status, RpcStatus::Ok.to_wire(), "ALLOW {what}");
        }
        for (what, method, n) in [
            ("policy state at 128 KiB + 1", rps, exactly(rps, psa) + 1),
            ("list at 64 KiB + 1", list, exactly(list, frame_max) + 1),
        ] {
            let r = decode(&encode(method, n));
            assert!(refused(&r), "DENY {what}: {:?}", r.status);
        }
    }

    #[test]
    fn an_envelope_refusal_never_reaches_the_host() {
        let host = Recorder::ok(b"never");
        let ask = |env: Result<proto::Envelope, prost::DecodeError>, neg: FeatureSet| {
            decode(&meta_response(&host, env, neg, node(0x4C)))
        };
        let refused = |r: &proto::ResponseEnvelope, status: RpcStatus, code: &str| {
            assert_eq!(r.status, status.to_wire(), "{r:?}");
            assert_eq!(code_of(r), code, "{r:?}");
            assert!(r.body.is_none(), "a refusal carries no body: {r:?}");
        };
        // DENY: an envelope that does not decode is 21 with ERR_MALFORMED_MESSAGE
        refused(
            &ask(proto::Envelope::decode(&[0xFF_u8][..]), negotiated()),
            RpcStatus::ProtocolViolation,
            "ERR_MALFORMED_MESSAGE",
        );
        // DENY: method 8 with bit 15 not negotiated, or not declared required, is 7 (INV-RPC-05)
        let without = FeatureSet::EMPTY.with(Feature::CORE_V1);
        refused(
            &ask(Ok(envelope(8, b"r".to_vec())), without),
            RpcStatus::RequiredFeatureUnknown,
            "ERR_UNSUPPORTED",
        );
        let mut undeclared = envelope(8, b"r".to_vec());
        undeclared.required = Some(FeatureSet::EMPTY.with(Feature::CORE_V1).into());
        refused(
            &ask(Ok(undeclared), negotiated()),
            RpcStatus::RequiredFeatureUnknown,
            "ERR_UNSUPPORTED",
        );
        // DENY: C2 methods the skeleton does not carry (2, 5 reserved, 16; 10 is ListObjects since XO ruling R1, 11
        // ListBuckets since bucket ops PR2a, 12 and 13 the pilot multipart listings, 14 S6.23 M5a's
        // ReadClusterMembership, 15 OwnMeterProducer since S4.21 5b-2) are 8
        for m in [2, 5, 16] {
            refused(
                &ask(Ok(envelope(m, b"r".to_vec())), negotiated()),
                RpcStatus::MethodUnsupported,
                "ERR_UNSUPPORTED",
            );
        }
        // DENY: an empty body, an over-bound body and a commit_id are 21
        refused(
            &ask(Ok(envelope(4, Vec::new())), negotiated()),
            RpcStatus::ProtocolViolation,
            "ERR_MALFORMED_MESSAGE",
        );
        refused(
            &ask(
                Ok(envelope(4, vec![0x41; meta::MAX_LOOKUP_CREDENTIAL + 1])),
                negotiated(),
            ),
            RpcStatus::ProtocolViolation,
            "ERR_MALFORMED_MESSAGE",
        );
        let mut committed = envelope(4, b"r".to_vec());
        if let Some(ids) = committed.ids.as_mut() {
            ids.commit_id = vec![0x99; 16];
        }
        refused(
            &ask(Ok(committed), negotiated()),
            RpcStatus::ProtocolViolation,
            "ERR_MALFORMED_MESSAGE",
        );
        assert_eq!(host.calls(), 0, "no refused envelope reached the adapter");
        // PRESERVE pair: the same envelope shape, valid, reaches it
        let ok = ask(Ok(envelope(4, b"r".to_vec())), negotiated());
        assert_eq!(ok.status, RpcStatus::Ok.to_wire());
        assert_eq!(host.calls(), 1);
    }

    #[test]
    fn a_c2_failure_takes_the_status_of_its_kind_and_keeps_its_own_code() {
        // nv-stx8's status rule (SEAM-08 §3.28): 12, 3, 13 (method 1 only) and 23, each with the failure's own
        // ErrorStatus and no body
        for (method, code, status) in [
            (
                4,
                nv_stx_errors::md::MD_QUORUM_UNAVAILABLE,
                RpcStatus::AuthorityUnavailable,
            ),
            (
                8,
                nv_stx_errors::md::MD_GUARD_KEY_UNKNOWN,
                RpcStatus::StaleGeneration,
            ),
            (1, err::ERR_CONCEALED_NOT_FOUND, RpcStatus::NotFound),
            (4, err::ERR_CONCEALED_NOT_FOUND, RpcStatus::Failed),
            (4, auz::AUZ_SERVICE_NOT_ASSIGNED, RpcStatus::Failed),
            (1, err::ERR_DEADLINE_EXCEEDED, RpcStatus::Failed),
        ] {
            let host = Recorder::failing(code);
            let r = decode(&meta_response(
                &host,
                Ok(envelope(method, b"r".to_vec())),
                negotiated(),
                node(0x4C),
            ));
            assert_eq!(r.status, status.to_wire(), "{method} {code}");
            assert_eq!(
                r.error.as_ref().map(|e| e.code),
                Some(code.get()),
                "{method}"
            );
            assert!(r.body.is_none());
            assert!(r.required.is_none());
        }
        // the adapter's own METHOD_UNSUPPORTED is 8, never 23
        let mut host = Recorder::ok(b"x");
        host.unsupported = true;
        let r = decode(&meta_response(
            &host,
            Ok(envelope(4, b"r".to_vec())),
            negotiated(),
            node(0x4C),
        ));
        assert_eq!(r.status, RpcStatus::MethodUnsupported.to_wire());
        assert_eq!(code_of(&r), "ERR_UNSUPPORTED");
    }

    #[test]
    fn a_session_slot_is_released_when_its_thread_panics() {
        let active = Arc::new(AtomicUsize::new(0));
        let limit = max_sessions();
        let mut slots: Vec<SessionSlot> = (0..limit)
            .map(|_| SessionSlot::claim(&active, limit).expect("a free slot"))
            .collect();
        // DENY: a claim beyond the cap is refused and leaves the count at the limit
        assert!(SessionSlot::claim(&active, limit).is_none());
        assert_eq!(active.load(Ordering::Acquire), limit);
        // a session thread that panics while holding its slot still releases it (the unwind runs the guard)
        let one = slots.pop().expect("a held slot");
        let joined = std::thread::spawn(move || {
            let _slot = one;
            panic!("a session thread panicked");
        })
        .join();
        assert!(joined.is_err());
        assert_eq!(active.load(Ordering::Acquire), limit - 1);
        // PRESERVE: the freed slot can be claimed again, and dropping every slot returns the count to zero
        let again = SessionSlot::claim(&active, limit).expect("the freed slot");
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

    /// A connected pair: storage's end, then the peer's.
    fn pair(tag: &str) -> (SeqpacketSocket, SeqpacketSocket) {
        let path = scratch_path(tag);
        let _ = std::fs::remove_file(&path);
        let l = SeqpacketListener::bind(&path, 0o600).expect("bind");
        let peer = nv_stx_transport::local_ipc::seqpacket::connect(&path).expect("connect");
        let me = l.accept().expect("accept");
        let _ = std::fs::remove_file(&path);
        (me, peer)
    }

    /// A pre-HELLO connection whose hello deadline passed 1 s ago, so the next timer run closes it; the peer has one
    /// HELLO-typed packet waiting.
    fn overdue_conn(tag: &str) -> (Conn, SeqpacketSocket) {
        let (me, peer) = pair(tag);
        let mut conn = Conn {
            sock: me,
            session: Session::new(Side::Acceptor, SessionConfig::default(), 0),
            started: Instant::now()
                .checked_sub(Duration::from_secs(6))
                .expect("clock"),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let h = FrameHeader::new(FrameType::Hello, 0, 0, 8, DecodeLimits::PRE_HELLO).expect("hdr");
        let mut pkt = h.encode().to_vec();
        pkt.extend_from_slice(&[0u8; 8]);
        peer.send(&pkt).expect("send");
        (conn, peer)
    }

    #[test]
    fn preserve_a_waiting_packet_is_read_before_the_timer_runs() {
        let stop = AtomicBool::new(false);
        let (mut conn, _peer) = overdue_conn("defer");
        // PRESERVE: the timer is overdue, but the packet that queued (as during a blocked send) is read first
        assert!(matches!(conn.recv(&stop), Recv::Frame(..)));
        // DENY: nothing waiting: the timer runs, and the overdue session closes
        assert!(matches!(conn.recv(&stop), Recv::Closed));
    }

    #[test]
    fn deny_deferring_the_timer_past_one_second_of_reading() {
        let stop = AtomicBool::new(false);
        let (mut conn, _peer) = overdue_conn("defer-bound");
        // the session has been reading waiting packets for 2 s: the timer runs although a packet waits
        conn.reading_since
            .set(Instant::now().checked_sub(Duration::from_secs(2)));
        assert!(matches!(conn.recv(&stop), Recv::Closed));
    }

    /// A connected pair whose sending end (`.0`) has a 200 ms send slice and a receive queue the test has filled, so
    /// its next send blocks until `.1` reads.
    fn full_pair(tag: &str) -> (SeqpacketSocket, SeqpacketSocket) {
        let (me, peer) = pair(tag);
        rustix::net::sockopt::set_socket_timeout(
            &me,
            rustix::net::sockopt::Timeout::Send,
            Some(Duration::from_millis(200)),
        )
        .expect("SO_SNDTIMEO");
        let mut sent = 0usize;
        while me.try_send(&[0x5A; 4096]).expect("fill") {
            sent += 1;
            assert!(sent < 1_000_000, "the socket never filled");
        }
        (me, peer)
    }

    #[test]
    fn preserve_a_send_that_waits_past_one_slice_for_a_slow_reader() {
        let (me, peer) = full_pair("slow");
        // the peer reads only after 1.2 s, six send slices later
        let reader = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1_200));
            let mut buf = [0u8; 8192];
            let mut got = 0usize;
            while let Ok(n) = peer.recv(&mut buf) {
                if n == 7 {
                    return got;
                }
                got += 1;
            }
            usize::MAX
        });
        let start = Instant::now();
        let waited = send_packet(
            &me,
            &[IoSlice::new(b"the "), IoSlice::new(b"end")],
            Duration::from_secs(10),
        )
        .expect("sent");
        // PRESERVE: the packet went once the peer read, after more than one slice (the old rule failed at the first)
        assert!(waited >= Duration::from_millis(1_000), "waited {waited:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
        drop(me);
        assert_ne!(
            reader.join().expect("reader"),
            usize::MAX,
            "the packet arrived"
        );
    }

    /// A socket whose first `refusals` sends fail with `errno` (nothing sent), then take every packet whole.
    struct NoMem {
        errno: rustix::io::Errno,
        refusals: std::cell::Cell<u32>,
        tries: std::cell::Cell<u32>,
        sent: std::cell::RefCell<Vec<Vec<u8>>>,
    }

    impl NoMem {
        fn new(errno: rustix::io::Errno, refusals: u32) -> Self {
            Self {
                errno,
                refusals: std::cell::Cell::new(refusals),
                tries: std::cell::Cell::new(0),
                sent: std::cell::RefCell::new(Vec::new()),
            }
        }
    }

    impl PacketSend for NoMem {
        fn try_send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<bool, SeqpacketError> {
            self.tries.set(self.tries.get() + 1);
            let left = self.refusals.get();
            if left > 0 {
                self.refusals.set(left - 1);
                return Err(self.errno.into());
            }
            self.sent
                .borrow_mut()
                .push(parts.iter().flat_map(|p| p.iter().copied()).collect());
            Ok(true)
        }
        fn send_vectored(&self, parts: &[IoSlice<'_>]) -> Result<(), SeqpacketError> {
            match self.try_send_vectored(parts)? {
                true => Ok(()),
                false => Err(SeqpacketError::Io(std::io::ErrorKind::WouldBlock.into())),
            }
        }
    }

    /// S6.29 arm B: sends the kernel refuses for want of memory (ENOBUFS, then ENOMEM) are retried after a pause, and
    /// the packet then goes exactly once with its bytes intact; the send reports that it waited.
    #[test]
    fn a_send_refused_for_want_of_memory_goes_once_memory_is_free() {
        for errno in [rustix::io::Errno::NOBUFS, rustix::io::Errno::NOMEM] {
            let sock = NoMem::new(errno, 3);
            let waited = send_packet(
                &sock,
                &[IoSlice::new(b"the "), IoSlice::new(b"window")],
                Duration::from_secs(10),
            )
            .expect("sent after the refusals");
            assert_eq!(sock.tries.get(), 4, "{errno:?}");
            assert_eq!(*sock.sent.borrow(), [b"the window".to_vec()], "{errno:?}");
            assert!(waited > Duration::ZERO, "{errno:?}: {waited:?}");
        }
    }

    /// A shortage that outlasts the retry budget (here the 300 ms idle bound) fails the send as short-of-memory, after
    /// several paced tries and within the bound; any other error (a lost peer) fails at once, never retried.
    #[test]
    fn a_shortage_past_the_budget_fails_as_short_of_memory_and_another_error_is_not_retried() {
        let sock = NoMem::new(rustix::io::Errno::NOBUFS, u32::MAX);
        let start = Instant::now();
        let (e, _) = send_packet(&sock, &[IoSlice::new(b"x")], Duration::from_millis(300))
            .expect_err("never sent");
        let took = start.elapsed();
        assert!(short_of_memory(&e), "{e:?}");
        assert!(took >= Duration::from_millis(300), "took {took:?}");
        assert!(took < Duration::from_secs(2), "took {took:?}");
        assert!(sock.tries.get() > 3, "tries {}", sock.tries.get());
        assert!(sock.sent.borrow().is_empty());

        let lost = NoMem::new(rustix::io::Errno::PIPE, u32::MAX);
        let (e, _) = send_packet(&lost, &[IoSlice::new(b"x")], Duration::from_secs(10))
            .expect_err("a lost peer");
        assert!(!short_of_memory(&e), "{e:?}");
        assert_eq!(lost.tries.get(), 1);
    }

    #[test]
    fn deny_a_send_whose_peer_never_reads_past_the_idle_bound() {
        let (me, _peer) = full_pair("stalled");
        let start = Instant::now();
        let got = send_packet(&me, &[IoSlice::new(b"the end")], Duration::from_millis(700));
        let took = start.elapsed();
        // DENY: no room for the whole idle bound: the send fails as the slice's timeout, not sooner, and not much later
        let (e, waited) = got.expect_err("a peer that never reads");
        assert!(
            matches!(&e, SeqpacketError::Io(io) if io.kind() == std::io::ErrorKind::WouldBlock),
            "{e:?}"
        );
        assert!(waited >= Duration::from_millis(700), "waited {waited:?}");
        assert!(took < Duration::from_secs(3), "took {took:?}");
    }

    use nv_stx_rpc::frame::DEFAULT_MAX_FRAME_BODY;

    /// The two machines in Ready without the identity exchange (the session rules, not the identities, are under test).
    fn ready_machine(side: Side, config: SessionConfig) -> Session {
        let hdr = |t| FrameHeader::new(t, 0, 0, 0, DecodeLimits::PRE_HELLO).expect("hdr");
        let mut s = Session::new(side, config, 0);
        let first = if side == Side::Acceptor {
            FrameType::Hello
        } else {
            FrameType::HelloAck
        };
        assert!(s.on_frame(hdr(first), b"", 1).is_empty());
        if side == Side::Initiator {
            s.send_finish(vec![0x30; 72]).expect("finish");
        }
        let negotiated = hello::Negotiated {
            major: 1,
            features: FeatureSet::EMPTY.with(Feature::CORE_V1),
            limits: Limits {
                max_frame_body: DEFAULT_MAX_FRAME_BODY,
                max_streams: 8,
                initial_event_credits: 16,
            },
        };
        s.hello_verified(negotiated, 2).expect("hello verified");
        if side == Side::Acceptor {
            assert!(s.on_frame(hdr(FrameType::HelloFinish), b"", 2).is_empty());
            s.finish_verified(2).expect("finish verified");
        }
        assert_eq!(s.phase(), Phase::Ready);
        s
    }

    /// What the lb side saw while it drove its machine.
    #[cfg(feature = "bed-config-source")]
    #[derive(Debug, Default)]
    struct LbSaw {
        closed: bool,
        pongs: u32,
        answered: bool,
    }

    /// Drives the lb's machine (PING every 50 ms, closing after 3 missed intervals) over `sock` for up to `dur`, until
    /// its session closes or storage's RESPONSE arrives.
    #[cfg(feature = "bed-config-source")]
    fn drive_lb(sock: &SeqpacketSocket, s: &mut Session, dur: Duration) -> LbSaw {
        let start = Instant::now();
        let mut saw = LbSaw::default();
        let mut buf = vec![0u8; HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize + 1];
        let run = |actions: Vec<Action>, saw: &mut LbSaw| {
            for a in actions {
                match a {
                    Action::Send { header, body } => {
                        let _ = sock.send(&[&header.encode()[..], &body].concat());
                    }
                    Action::Close { .. } | Action::PeerError { .. } => saw.closed = true,
                    _ => {}
                }
            }
        };
        while start.elapsed() < dur && !saw.closed && !saw.answered {
            let now = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
            run(s.poll(now), &mut saw);
            if matches!(poll_in(sock.as_fd(), 5), Ok(true)) {
                let Ok(n) = sock.recv(&mut buf) else {
                    saw.closed = true;
                    break;
                };
                let Ok((h, body)) = frame::decode_datagram(&buf[..n], s.decode_limits()) else {
                    saw.closed = true;
                    break;
                };
                match h.frame_type() {
                    FrameType::Pong => saw.pongs += 1,
                    FrameType::Response => saw.answered = true,
                    _ => {}
                }
                let body = body.to_vec();
                run(s.on_frame(h, &body, now), &mut saw);
            }
        }
        saw
    }

    /// A Ready session's keys for an exec stream (no capability or permit key: the session rules are under test).
    fn ready_keys() -> ReadyKeys {
        let node = NodeId::from_bytes([0x1E; 16]).expect("node");
        let service = ServiceInstanceRef {
            node,
            role: nv_stx_types::topology::ServiceRole::Lb,
        };
        ReadyKeys {
            cap_key: None,
            permit_key: None,
            lb: LbExecPeer {
                service,
                admission: nv_stx_types::context::AdmissionRef {
                    admission: nv_stx_types::id::AdmissionId::from_bytes([0x1F; 16])
                        .expect("admission"),
                    generation: nv_stx_types::generation::AdmissionGeneration::new(2)
                        .expect("generation"),
                    service,
                },
                instance: proto::InstanceRef {
                    instance_id: vec![0x1C; 16],
                    generation: 1,
                },
                namespaces: nv_stx_identity::decision::codec::NamespaceScope::Pool,
            },
            negotiated: FeatureSet::EMPTY.with(Feature::CORE_V1),
            lb_node: node,
            // WP-D3-17 L2: neither decision expires in these session-rule tests, on a synced (non-zero) clock (a 0 is
            // no trusted time and refuses every Dispatch, L2a review M2)
            admitted: ExecAdmission {
                own: Arc::new(HeldDecision::new(OwnDecision {
                    bytes: Vec::new(),
                    admission_id: [0x1D; 16],
                    generation: 1,
                    node_id: [0x1B; 16],
                    device_admission: [0; 16],
                    service_key_spki_sha256: [0; 32],
                    decision_mode: nv_stx_identity::decision::DecisionMode::Development,
                    development_epoch: 0,
                    issued_at_ms: 0,
                    not_after_ms: u64::MAX,
                    served: false,
                    revocation: OwnRevocation(None),
                })),
                clock: || (1, UnixTime::since_unix_epoch(Duration::from_millis(1))),
                peer_not_after_ms: u64::MAX,
                peer_revocation: None,
            },
            #[cfg(feature = "data-path")]
            own_local: None,
            _charge: Arc::new(session_budget::SessionBudget::new(1, 0))
                .charge(session_budget::BudgetRole::Lb, node)
                .expect("an lb slot"),
        }
    }

    // ---- WP-D3-17 L2b review HIGH 1 and MED 2: the established session's per-request revocation checks ---------------

    /// The lb node [`ready_keys`] names.
    const L2B_LB_NODE: [u8; 16] = [0x1E; 16];

    /// The lb's verified service decision for `node` (the fields the per-request check reads: its node, generation and
    /// lineage), as HELLO would have verified it.
    fn l2b_lb_decision(node: [u8; 16]) -> nv_stx_identity::decision::AdmissionDecision {
        use nv_stx_identity::decision::codec::{
            NamespaceScope, Separation, ServiceScope, ServiceTerms,
        };
        use nv_stx_identity::decision::{AdmissionDecision, DecisionCommon, DecisionMode};
        AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0x1F; 16],
                generation: 2,
                trust_domain: "prod".to_owned(),
                cluster_id: [0x5C; 16],
                node_id: node,
                key_epoch: 1,
                hardware_class: "generic-host".to_owned(),
                evidence_digest: [0; 32],
                challenge_id: [0xC2; 16],
                claims: Vec::new(),
                policy: ([0xB1; 16], 1),
                reference_set: ([0xB2; 16], 1),
                collateral_generation: 1,
                verifier: ([0x4D; 16], "test".to_owned()),
                issued_at_ms: 0,
                not_after_ms: u64::MAX,
                audience: vec![PEER_AUDIENCE.to_owned()],
                mode: DecisionMode::Production,
                extensions: Vec::new(),
                separation: Separation::Host,
                trust_root: None,
            },
            service: Some(ServiceTerms {
                device_decision: ([0xD1; 16], 1),
                role: u64::from(LB_ROLE),
                qualifier: None,
                service_key_spki_sha256: [0x5B; 32],
                cert_serial: Vec::new(),
                software: Vec::new(),
                scope: ServiceScope {
                    pools: Vec::new(),
                    namespaces: NamespaceScope::Pool,
                    scope_generation: 1,
                },
                config_generation: 1,
                development_epoch: 1,
                instance_id: None,
            }),
        }
    }

    /// [`ready_keys`] (the relay bit negotiated too) whose lb peer is held to a test feed (`FeedClient::test_detached`,
    /// fed through the view's own enforce path), with that feed to revoke the lb through.
    fn l2b_revocable_keys() -> (ReadyKeys, Arc<RunningFeed>) {
        let mut keys = ready_keys();
        keys.negotiated = negotiated().with(Feature::TRANSPORT_LOCAL_RELAY);
        let feed = Arc::new(RunningFeed {
            client: FeedClient::test_detached("prod", [0x5C; 16], 120_000, || 1),
            max_staleness_ms: 120_000,
            lifetime_short: AtomicBool::new(false),
        });
        keys.admitted.peer_revocation = Some((
            Arc::clone(&feed),
            Arc::new(RevocationCheck::new(l2b_lb_decision(L2B_LB_NODE))),
        ));
        (keys, feed)
    }

    /// An entry revoking every decision of the session's lb node, applied to `feed` as a verified message's would be.
    fn l2b_revoke(feed: &RunningFeed) {
        feed.client
            .test_enforce(&[nv_stx_identity::revocation::RevocationEntry {
                id: [0xE6; 16],
                subject: nv_stx_identity::revocation::Subject::Node {
                    node_id: L2B_LB_NODE,
                    below_key_epoch: None,
                },
                reason: 1,
                effective_generation: 1,
                effective_from_ms: 0,
                issued_by: [0x4D; 16],
            }])
            .expect("enforced");
    }

    /// A Ready acceptor connection on `sock`.
    fn l2b_conn(sock: SeqpacketSocket) -> Conn {
        let mut conn = Conn {
            sock,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        conn
    }

    /// The lb opens a stream and sends `env` as its REQUEST from `peer`; `conn` reads it. The stream and the envelope.
    fn l2b_request(
        lb: &mut Session,
        peer: &SeqpacketSocket,
        conn: &mut Conn,
        env: &proto::Envelope,
    ) -> (u64, Result<proto::Envelope, prost::DecodeError>) {
        let id = lb.open_stream().expect("open");
        let bytes = env.encode_to_vec();
        let len = u32::try_from(bytes.len()).expect("len");
        let req =
            FrameHeader::new(FrameType::Request, 0, id, len, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &bytes[..]].concat())
            .expect("request");
        let stop = AtomicBool::new(false);
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        let env = proto::Envelope::decode(conn.body(n));
        conn.wipe(n);
        (h.stream_id(), env)
    }

    /// The answer the lb got on `peer`: its status and the error code's registered name (empty without one).
    fn l2b_answer(peer: &SeqpacketSocket, lb: &Session) -> (u32, String) {
        let packet = recv_packet(peer);
        let (h, body) = frame::decode_datagram(&packet, lb.decode_limits()).expect("frame");
        assert_eq!(h.frame_type(), FrameType::Response);
        let r = decode(body);
        (r.status, code_of(&r))
    }

    /// A META host that counts the calls it serves (each answered with its body).
    #[derive(Default)]
    struct L2bCounted(AtomicUsize);

    impl MetaServe for L2bCounted {
        fn serve_meta(
            &self,
            _: &ServiceInstanceRef,
            _: u16,
            body: &[u8],
            _: Duration,
        ) -> Result<Zeroizing<Vec<u8>>, MetaFailure> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Zeroizing::new(body.to_vec()))
        }
    }

    /// WP-D3-17 L2b review HIGH 1 (SEAM-13 INV-ID-11): a revoked lb keeps no META on its established session. ALLOW,
    /// before the revocation: a META call through the concurrent arm (`MetaInflight::start`) and through the inline arm
    /// (`answer_meta`, the one a META during a Dispatch takes) each reach the metadata host and are answered OK. DENY,
    /// after an entry revoking the lb's node is applied to the feed, on the same session: both arms answer `FAILED` with
    /// `ID_ADMISSION_REVOKED` at once, and the host is never called again.
    #[test]
    fn l2b_high1_a_revoked_lb_reaches_no_metadata_host_on_its_established_session() {
        let (me, peer) = pair("l2b-meta-revoked");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let mut conn = l2b_conn(me);
        let (keys, feed) = l2b_revocable_keys();
        let host = Arc::new(L2bCounted::default());
        let shared: Arc<dyn MetaServe> = Arc::clone(&host) as Arc<dyn MetaServe>;
        let mut q = MetaInflight::new().expect("the wake pair");
        let meta = envelope(meta::method::RESOLVE_READ, b"plan".to_vec());
        let ok = (RpcStatus::Ok.to_wire(), String::new());
        let revoked = (
            RpcStatus::Failed.to_wire(),
            "ID_ADMISSION_REVOKED".to_owned(),
        );
        // ALLOW
        let (id, env) = l2b_request(&mut lb, &peer, &mut conn, &meta);
        assert!(q.start(&mut conn, id, env, &shared, &keys));
        assert!(q.flush(&mut conn));
        assert_eq!(l2b_answer(&peer, &lb), ok, "concurrent arm, before");
        let (id, env) = l2b_request(&mut lb, &peer, &mut conn, &meta);
        assert!(answer_meta(&mut conn, id, env, &*host, &keys));
        assert_eq!(l2b_answer(&peer, &lb), ok, "inline arm, before");
        assert_eq!(host.0.load(Ordering::SeqCst), 2);
        // the lb is revoked on its established session
        l2b_revoke(&feed);
        // DENY
        let (id, env) = l2b_request(&mut lb, &peer, &mut conn, &meta);
        assert!(q.start(&mut conn, id, env, &shared, &keys));
        assert_eq!(l2b_answer(&peer, &lb), revoked, "concurrent arm, after");
        assert_eq!(q.pending, 0, "never handed to the host");
        let (id, env) = l2b_request(&mut lb, &peer, &mut conn, &meta);
        assert!(answer_meta(&mut conn, id, env, &*host, &keys));
        assert_eq!(l2b_answer(&peer, &lb), revoked, "inline arm, after");
        assert_eq!(
            host.0.load(Ordering::SeqCst),
            2,
            "the host saw nothing more"
        );
    }

    /// The exec server of the BindRelayPool and Dispatch tests: counts the Dispatches it answers (OK); never a credit.
    #[cfg(feature = "data-path")]
    struct L2bExec(Arc<AtomicUsize>);

    #[cfg(feature = "data-path")]
    impl ExecConn for L2bExec {
        fn reserve(
            &mut self,
            _env: &proto::Envelope,
            _r: &nv_stx_rpc::proto::exec::ReserveCredits,
        ) -> proto::ResponseEnvelope {
            panic!("no ReserveCredits is sent");
        }

        fn dispatch(
            &mut self,
            _env: &proto::Envelope,
            _d: &nv_stx_rpc::proto::exec::Dispatch,
            _kind: nv_stx_rpc::exec::TargetKind,
            _io: &mut dyn crate::exec::route_put::StreamIo,
        ) -> proto::ResponseEnvelope {
            self.0.fetch_add(1, Ordering::SeqCst);
            proto::ResponseEnvelope {
                status: RpcStatus::Ok.to_wire(),
                error: None,
                required: None,
                body: None,
            }
        }
    }

    /// A valid `BindRelayPool` (EXEC 5, bit 19 required, no scope; one slot of the first allowed size).
    #[cfg(feature = "data-path")]
    fn l2b_bind_relay() -> proto::Envelope {
        let mut e = envelope(meta::method::RESOLVE_READ, Vec::new());
        e.service = service::EXEC;
        e.method = nv_stx_rpc::exec::method::BIND_RELAY_POOL;
        e.required = Some(
            FeatureSet::EMPTY
                .with(Feature::TRANSPORT_LOCAL_RELAY)
                .into(),
        );
        e.scope = None;
        e.body = Some(proto::envelope::Body::BindRelayPool(
            nv_stx_rpc::proto::exec::BindRelayPool {
                slots: 1,
                slot_size: nv_stx_rpc::exec::RELAY_SLOT_SIZES[0],
            },
        ));
        e
    }

    /// WP-D3-17 L2b review HIGH 1 (BindRelayPool) and MED 2 (storage's per-Dispatch closure is consulted), through
    /// `answer_exec` on one established session. ALLOW, before the revocation: a Dispatch reaches the exec server (OK),
    /// and a `BindRelayPool` reaches the bind itself (its own refusal of a packet with no descriptor, `TRANSPORT_
    /// UNAVAILABLE`, never an identity code). DENY, after an entry revoking the lb's node is applied to the feed: the
    /// Dispatch and the `BindRelayPool` are each `FAILED` with `ID_ADMISSION_REVOKED`, the exec server is never called,
    /// and the bind is closed for the session. A wiring that dropped the feed's closure from `ExecAdmission::check` or
    /// skipped the check on the bind fails the DENY half.
    #[cfg(feature = "data-path")]
    #[test]
    fn l2b_high1_med2_a_revoked_lb_binds_no_relay_and_dispatches_nothing() {
        let (me, peer) = pair("l2b-exec-revoked");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let mut conn = l2b_conn(me);
        conn.take_fd = true;
        let (keys, feed) = l2b_revocable_keys();
        let calls = Arc::new(AtomicUsize::new(0));
        let mut exec = L2bExec(Arc::clone(&calls));
        let stop = AtomicBool::new(false);
        let get = crate::exec::tests::get(0x02, "token-get-a", 7);
        let bind = l2b_bind_relay();
        let mut ask = |lb: &mut Session, conn: &mut Conn, env: &proto::Envelope| {
            let (id, decoded) = l2b_request(lb, &peer, conn, env);
            let decoded = decoded.expect("an envelope");
            assert!(answer_exec(
                conn, id, &decoded, &mut exec, None, &keys, &stop
            ));
            l2b_answer(&peer, lb)
        };
        // ALLOW
        assert_eq!(
            ask(&mut lb, &mut conn, &get),
            (RpcStatus::Ok.to_wire(), String::new()),
            "Dispatch, before"
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let (status, code) = ask(&mut lb, &mut conn, &bind);
        assert_eq!(
            status,
            RpcStatus::TransportUnavailable.to_wire(),
            "the bind itself answers (no descriptor), {code}"
        );
        assert!(!code.starts_with("ID_"), "{code}");
        // the lb is revoked on its established session
        l2b_revoke(&feed);
        let revoked = (
            RpcStatus::Failed.to_wire(),
            "ID_ADMISSION_REVOKED".to_owned(),
        );
        // DENY
        conn.take_fd = true;
        assert_eq!(ask(&mut lb, &mut conn, &get), revoked, "Dispatch, after");
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "never reached the exec server"
        );
        assert_eq!(
            ask(&mut lb, &mut conn, &bind),
            revoked,
            "BindRelayPool, after"
        );
        assert!(!conn.take_fd, "the bind is closed for the session");
        assert!(conn.relay.is_none());
    }

    /// D36 (c), nv-stx8 (SEAM-09 INV-TR-05): an early window the session read before `Accepted` is held, and when the
    /// stream ends without it (a refusal, a deadline, a cancel, a lost peer: the `ConnStream` drops) its slot reads zero:
    /// the receive buffer's window bytes and the held decoded copy alike.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn an_early_windows_slot_reads_zero_after_a_refusal() {
        use nv_stx_rpc::proto::exec as px;
        use px::stream_event::Event;
        let (me, peer) = pair("early-wipe");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let id = lb.open_stream().expect("open");
        let req = FrameHeader::new(FrameType::Request, 0, id, 1, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &[0u8][..]].concat())
            .expect("request");
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        conn.wipe(n);
        let keys = ready_keys();
        let window = px::StreamEvent {
            event: Some(Event::WindowPosted(px::WindowPosted {
                seq: 0,
                logical_offset: 0,
                len: 4096,
                window: vec![0xA5; 4096],
                crc32c: 1,
            })),
        };
        let body = window.encode_to_vec();
        let len = u32::try_from(body.len()).expect("len");
        let eh =
            FrameHeader::new(FrameType::Event, 0, id, len, DecodeLimits::PRE_HELLO).expect("hdr");
        peer.send(&[&eh.encode()[..], &body[..]].concat())
            .expect("early window");
        let n = HEADER_LEN + body.len();
        {
            let mut io = ConnStream {
                conn: &mut conn,
                id,
                stop: &stop,
                meta: None,
                keys: &keys,
                pending: std::collections::VecDeque::new(),
                owed: 0,
                unwiped: 0,
            };
            // the session reads the early window while the worker admits the PUT (keepalive keeps it in `pending`)
            let ev = io.pump().ok().flatten().expect("the early window");
            io.pending.push_back(ev);
            assert_eq!(crate::exec::route_put::StreamIo::held_windows(&io), vec![0]);
            assert!(
                io.conn.buf[HEADER_LEN..n].iter().any(|b| *b != 0),
                "held: its bytes are still in the slot"
            );
            // the PUT is refused before Accepted: the stream drops
        }
        assert!(
            conn.buf[..n].iter().all(|b| *b == 0),
            "the receive slot reads zero after the refusal"
        );
        // the held decoded copy is zeroed in place before it is freed
        let mut held = std::collections::VecDeque::from([window]);
        wipe_held(&mut held);
        let Some(Event::WindowPosted(w)) = &held[0].event else {
            panic!("the held window");
        };
        assert_eq!(w.window.len(), 4096);
        assert!(w.window.iter().all(|b| *b == 0), "the held copy reads zero");
    }

    /// S6.27 (the PUT copy-cut, item a, `put_zero_copy`): a PUT window read with `recv_event_shared` is received into
    /// a pooled buffer of its own and decoded as a slice of it: the window's bytes are the very memory the packet was
    /// received into (the `frame_pool` test seam names it), never the connection's buffer, which stays all zero. A copy
    /// anywhere between the `recv` and the decoded window (a decode into a `Vec`, a staging buffer) moves the window's
    /// address out of the received packet and fails this. DENY (the oracle discriminates): the same frame read with
    /// `recv_event` is decoded from the connection's buffer into a `Vec` copy, outside the packet's memory.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn s627_a_shared_window_is_a_slice_of_the_packet_it_was_received_into() {
        use nv_stx_rpc::proto::exec as px;
        use px::stream_event::Event;
        use px::stream_event_shared::Event as Shared;
        let (me, peer) = pair("s627-shared");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let id = lb.open_stream().expect("open");
        let req = FrameHeader::new(FrameType::Request, 0, id, 1, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &[0u8][..]].concat())
            .expect("request");
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        conn.wipe(n);
        let keys = ready_keys();
        let bytes: Vec<u8> = (0..61_440u32).map(|i| (i % 251) as u8).collect();
        let window = |seq: u32| px::StreamEvent {
            event: Some(Event::WindowPosted(px::WindowPosted {
                seq,
                logical_offset: u64::from(seq) * 61_440,
                len: 61_440,
                window: bytes.clone(),
                crc32c: 7,
            })),
        };
        for seq in 0..2 {
            let body = window(seq).encode_to_vec();
            let len = u32::try_from(body.len()).expect("len");
            let eh = FrameHeader::new(FrameType::Event, 0, id, len, DecodeLimits::PRE_HELLO)
                .expect("hdr");
            peer.send(&[&eh.encode()[..], &body[..]].concat())
                .expect("window");
        }
        let n = HEADER_LEN + window(0).encode_to_vec().len();
        let within = |p: &[u8], (at, len): (usize, usize)| {
            let a = p.as_ptr() as usize;
            a >= at && a + p.len() <= at + len
        };
        let mut io = ConnStream {
            conn: &mut conn,
            id,
            stop: &stop,
            meta: None,
            keys: &keys,
            pending: std::collections::VecDeque::new(),
            owed: 0,
            unwiped: 0,
        };
        // ALLOW: the shared read
        let ev = crate::exec::route_put::StreamIo::recv_event_shared(&mut io).expect("window 0");
        let Some(Shared::WindowPosted(w)) = ev.event else {
            panic!("a window");
        };
        let packet = frame_pool::tests::last_frame().expect("received into a pooled buffer");
        assert_eq!(packet.1, n, "the whole packet");
        assert_eq!(&w.window[..], bytes.as_slice(), "the window's bytes");
        assert_eq!((w.seq, w.len, w.crc32c), (0, 61_440, 7));
        assert!(
            within(&w.window, packet),
            "the window is a slice of the received packet"
        );
        let cbuf = (io.conn.buf.as_ptr() as usize, io.conn.buf.len());
        assert!(!within(&w.window, cbuf));
        assert!(
            io.conn.buf.iter().all(|b| *b == 0),
            "the connection's buffer never held the window"
        );
        // DENY: the plain read of the next window decodes a Vec copy out of the connection's buffer
        let ev = crate::exec::route_put::StreamIo::recv_event(&mut io).expect("window 1");
        let Some(Event::WindowPosted(p)) = ev.event else {
            panic!("a window");
        };
        assert_eq!(p.window, bytes);
        assert_eq!(
            frame_pool::tests::last_frame(),
            Some(packet),
            "no pooled receive for the plain read"
        );
        assert!(
            !within(&p.window, packet) && !within(&p.window, cbuf),
            "a copy"
        );
    }

    /// D36 per-window cost, receive side (the rule agreed with lane nv-stx8). PRESERVE: a received PUT window's frame
    /// bytes are not wiped (the decode copied them out; the next frame overwrites them). DENY: every other event
    /// (`Accepted`, with its payload-channel token) and a frame that fails to decode are wiped after the decode.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn only_a_received_put_window_skips_the_per_frame_wipe() {
        use nv_stx_rpc::proto::exec as px;
        use px::stream_event::Event;
        let (me, peer) = pair("recv-wipe");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let id = lb.open_stream().expect("open");
        let req = FrameHeader::new(FrameType::Request, 0, id, 1, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &[0u8][..]].concat())
            .expect("request");
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        conn.wipe(n);
        let keys = ready_keys();
        let send = |body: &[u8]| {
            let len = u32::try_from(body.len()).expect("len");
            let h = FrameHeader::new(FrameType::Event, 0, id, len, DecodeLimits::PRE_HELLO)
                .expect("hdr");
            peer.send(&[&h.encode()[..], body].concat()).expect("event");
            HEADER_LEN + body.len()
        };
        let window = px::StreamEvent {
            event: Some(Event::WindowPosted(px::WindowPosted {
                seq: 0,
                logical_offset: 0,
                len: 4096,
                window: vec![0xA5; 4096],
                crc32c: 1,
            })),
        };
        let accepted = px::StreamEvent {
            event: Some(Event::Accepted(px::Accepted {
                payload_bind: Some(px::PayloadChannelToken {
                    namespace: vec![1; 16],
                    token: vec![0xEE; 32],
                    ttl_ms: 10_000,
                }),
                ..Default::default()
            })),
        };
        // a body whose first field claims 127 bytes where 62 remain
        let mut garbage = vec![0u8; 64];
        garbage[0] = 0x0A;
        garbage[1] = 0x7F;
        let mut io = ConnStream {
            conn: &mut conn,
            id,
            stop: &stop,
            meta: None,
            keys: &keys,
            pending: std::collections::VecDeque::new(),
            owed: 0,
            unwiped: 0,
        };
        // PRESERVE
        let n = send(&window.encode_to_vec());
        assert_eq!(io.pump().ok().flatten(), Some(window));
        assert!(
            io.conn.buf[HEADER_LEN..n].iter().any(|b| *b != 0),
            "a PUT window's bytes are not wiped per frame"
        );
        // DENY
        let n = send(&accepted.encode_to_vec());
        assert_eq!(io.pump().ok().flatten(), Some(accepted));
        assert!(
            io.conn.buf[..n].iter().all(|b| *b == 0),
            "Accepted's frame, its token included, is wiped"
        );
        let n = send(&garbage);
        assert!(io.pump().is_err(), "an undecodable event ends the stream");
        assert!(
            io.conn.buf[..n].iter().all(|b| *b == 0),
            "an undecodable frame is wiped"
        );
    }

    /// S5.10 task 2, local IPC half (the local half of SEAM-09 CT-TR-21): a late completion of an ended `Dispatch`
    /// stream, over the real `rpc.sock` SEQPACKET session. The lb's stream 1 ended (its last event carried
    /// `END_STREAM`, storage closed its half), and the lb's stream 3 is the open `Dispatch`. ALLOW: stream 3's own
    /// window is delivered to it. DENY: a `WindowPosted` on stream 1 afterwards is never delivered to stream 3; storage
    /// ends the session with one SESSION_ERROR `PROTOCOL_VIOLATION`.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_late_window_of_an_ended_dispatch_stream_never_reaches_the_open_one() {
        use nv_stx_rpc::proto::exec as px;
        use px::stream_event::Event;
        let (me, peer) = pair("late-window");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let limits = lb.decode_limits();
        let send = |ft: FrameType, flags: u16, id: u64, body: &[u8]| {
            let len = u32::try_from(body.len()).expect("len");
            let h = FrameHeader::new(ft, flags, id, len, limits).expect("hdr");
            peer.send(&[&h.encode()[..], body].concat()).expect("send");
        };
        let window = |fill: u8| px::StreamEvent {
            event: Some(Event::WindowPosted(px::WindowPosted {
                seq: 0,
                logical_offset: 0,
                len: 16,
                window: vec![fill; 16],
                crc32c: 1,
            })),
        };
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let take = |conn: &mut Conn| {
            let Recv::Frame(h, n) = conn.recv(&stop) else {
                panic!("the lb's frame");
            };
            assert!(!conn.feed(h, n), "a frame of the lb's own streams");
            conn.wipe(n);
        };
        // the earlier Dispatch: opened, its last event sent with END_STREAM, storage's half closed
        let old = lb.open_stream().expect("open");
        send(FrameType::Request, 0, old, &[0]);
        take(&mut conn);
        send(
            FrameType::Event,
            END_STREAM,
            old,
            &window(0x01).encode_to_vec(),
        );
        take(&mut conn);
        conn.session.local_end(old).expect("storage ends its half");
        assert!(!conn.session.open_streams().contains(&old));
        // the open Dispatch
        let id = lb.open_stream().expect("open");
        assert_ne!(id, old);
        send(FrameType::Request, 0, id, &[0]);
        take(&mut conn);
        let keys = ready_keys();
        let mut io = ConnStream {
            conn: &mut conn,
            id,
            stop: &stop,
            meta: None,
            keys: &keys,
            pending: std::collections::VecDeque::new(),
            owed: 0,
            unwiped: 0,
        };
        // ALLOW: the open stream's own window
        send(FrameType::Event, 0, id, &window(0x03).encode_to_vec());
        assert_eq!(io.pump().ok().flatten(), Some(window(0x03)));
        // DENY: the ended stream's late window
        // SEAM-09 INV-TR-31: a completion of an ended stream is stale; it is never applied to the open one
        send(FrameType::Event, 0, old, &window(0x01).encode_to_vec());
        assert!(
            io.pump().is_err(),
            "a late window of an ended stream ends the session"
        );
        let packet = recv_packet(&peer);
        let (h, body) = frame::decode_datagram(&packet, limits).expect("frame");
        assert_eq!(h.frame_type(), FrameType::SessionError);
        assert_eq!(
            proto::SessionError::decode(body).expect("body").status,
            RpcStatus::ProtocolViolation.to_wire()
        );
    }

    /// XO order, 7 November 2026 (frame decode: 8 STREAM_CREDIT frames per 64 KiB PUT on main). PRESERVE: a 64 KiB
    /// PUT's 4 lb events (2 WindowPosted, StreamEnd, the permit) cost no STREAM_CREDIT, and a 40-event stream still
    /// flows, its credits returned in 5 batches of 8 (`credit_batch` of 16) with the lb never short of a credit.
    /// DENY: flow control still bounds memory: with storage taking nothing more, the lb's machine sends exactly its
    /// 16-credit window and refuses the 17th event.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_small_puts_events_cost_no_stream_credit_and_a_long_stream_is_still_bounded() {
        use nv_stx_rpc::proto::exec as px;
        let (me, peer) = pair("credit-batch");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let id = lb.open_stream().expect("open");
        let req = FrameHeader::new(FrameType::Request, 0, id, 1, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &[0u8][..]].concat())
            .expect("request");
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        conn.wipe(n);
        let keys = ready_keys();
        let mut io = ConnStream {
            conn: &mut conn,
            id,
            stop: &stop,
            meta: None,
            keys: &keys,
            pending: std::collections::VecDeque::new(),
            owed: 0,
            unwiped: 0,
        };
        let event = |seq: u32| px::StreamEvent {
            event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                seq,
                logical_offset: u64::from(seq) * 16,
                len: 16,
                window: vec![0xA5; 16],
                crc32c: 1,
            })),
        };
        // the lb sends one event only with one of its machine's credits
        let send = |lb: &mut Session, seq: u32| -> Result<(), nv_stx_rpc::machine::LocalError> {
            lb.send_event(id)?;
            let body = event(seq).encode_to_vec();
            let len = u32::try_from(body.len()).expect("len");
            let h =
                FrameHeader::new(FrameType::Event, 0, id, len, lb.decode_limits()).expect("hdr");
            peer.send(&[&h.encode()[..], &body].concat())
                .expect("event");
            Ok(())
        };
        // every STREAM_CREDIT storage has sent so far, fed to the lb's machine: (frames, events)
        let mut buf = vec![0u8; HEADER_LEN + DEFAULT_MAX_FRAME_BODY as usize + 1];
        let mut drain = |lb: &mut Session| {
            let (mut frames, mut events) = (0u32, 0u32);
            while matches!(poll_in(peer.as_fd(), 0), Ok(true)) {
                let n = peer.recv(&mut buf).expect("recv");
                let (h, body) =
                    frame::decode_datagram(&buf[..n], lb.decode_limits()).expect("frame");
                assert_eq!(
                    h.frame_type(),
                    FrameType::StreamCredit,
                    "storage sends only credit here"
                );
                frames += 1;
                events += proto::Credit::decode(body).expect("credit").events;
                assert!(lb.on_frame(h, body, 1).is_empty());
            }
            (frames, events)
        };
        // PRESERVE: a 64 KiB PUT's 4 events
        for seq in 0..4 {
            send(&mut lb, seq).expect("a credit for each of the PUT's events");
            assert_eq!(io.pump().ok().flatten(), Some(event(seq)));
        }
        assert_eq!(drain(&mut lb), (0, 0), "a small PUT costs no STREAM_CREDIT");
        // PRESERVE: 36 more, each sent as soon as the lb has a credit
        let (mut frames, mut events) = (0, 0);
        for seq in 4..40 {
            send(&mut lb, seq).expect("the lb is never short of a credit");
            assert_eq!(io.pump().ok().flatten(), Some(event(seq)));
            let (f, e) = drain(&mut lb);
            frames += f;
            events += e;
        }
        assert_eq!(
            (frames, events),
            (5, 40),
            "40 events' credits in 5 batches of 8"
        );
        // DENY: storage takes nothing more; the lb sends its full window of 16 and no 17th
        for seq in 40..56 {
            send(&mut lb, seq).expect("the window");
        }
        assert_eq!(
            send(&mut lb, 56),
            Err(nv_stx_rpc::machine::LocalError::NoCredit),
            "the 17th event past the last credit is refused"
        );
    }

    /// One exec stream from a liveness-strict lb while storage's operation takes 400 ms (8 of the lb's 50 ms PING
    /// intervals); `serve` runs it through `exec::serve::serving`, else on the session thread as before the fix.
    #[cfg(feature = "bed-config-source")]
    fn slow_operation(tag: &str, serve: bool) -> LbSaw {
        let (me, peer) = pair(tag);
        let lb_config = SessionConfig {
            ping_interval_ms: 50,
            ping_miss_limit: 3,
            ..SessionConfig::default()
        };
        let mut lb = ready_machine(Side::Initiator, lb_config);
        let id = lb.open_stream().expect("open");
        let req = FrameHeader::new(FrameType::Request, 0, id, 1, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &[0u8][..]].concat())
            .expect("request");
        let lb_side = std::thread::spawn(move || drive_lb(&peer, &mut lb, Duration::from_secs(2)));

        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        conn.wipe(n);
        let keys = ready_keys();
        let op = || std::thread::sleep(Duration::from_millis(400));
        {
            let mut io = ConnStream {
                conn: &mut conn,
                id,
                stop: &stop,
                meta: None,
                keys: &keys,
                pending: std::collections::VecDeque::new(),
                owed: 0,
                unwiped: 0,
            };
            if serve {
                assert_eq!(crate::exec::serve::serving(&mut io, op), Some(()));
            } else {
                op();
            }
        }
        let resp = proto::ResponseEnvelope {
            status: RpcStatus::Ok.to_wire(),
            error: None,
            required: None,
            body: None,
        };
        let _ = send_terminal(&mut conn, None, id, &resp);
        lb_side.join().expect("the lb side")
    }

    /// XO order, 7 November 2026 (the >20 s Complete answered 503 after it committed). PRESERVE: while storage's
    /// operation runs through `serving` for 8 of the lb's PING intervals, storage answers every PING, the lb's session
    /// stays up and the lb gets the answer. DENY (the bug, paired): the same operation on the session thread answers no
    /// PING, and the lb's liveness ends the session before the answer.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_slow_operation_keeps_the_session_alive_only_while_storage_serves_it() {
        let served = slow_operation("live-served", true);
        assert!(!served.closed, "{served:?}");
        assert!(served.answered, "{served:?}");
        assert!(served.pongs >= 3, "{served:?}");
        let blocked = slow_operation("live-blocked", false);
        assert!(blocked.closed, "{blocked:?}");
        assert!(!blocked.answered, "{blocked:?}");
    }

    /// Operator q44 R-E (the bench of 7 November 2026: every first relay GET of a session was refused because its post
    /// went out with `len` 12). ALLOW: a relay post (`window` the 12-byte slot reference) reaches the lb with the slot's
    /// `len` unchanged. PRESERVE: an inline window still goes out in place, its `len` the bytes it carries.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_relay_post_keeps_its_slot_length_and_an_inline_window_its_bytes() {
        use crate::exec::route_put::StreamIo as _;
        use nv_stx_rpc::proto::exec as px;
        let (me, peer) = pair("relay-post-len");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let id = lb.open_stream().expect("open");
        let req = FrameHeader::new(FrameType::Request, 0, id, 1, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &[0u8][..]].concat())
            .expect("request");
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        conn.wipe(n);
        let keys = ready_keys();
        let post = |len: u32, window: Vec<u8>| px::StreamEvent {
            event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                seq: 0,
                logical_offset: 0,
                len,
                window,
                crc32c: 7,
            })),
        };
        let reference = vec![0x5A; 12];
        {
            let mut io = ConnStream {
                conn: &mut conn,
                id,
                stop: &stop,
                meta: None,
                keys: &keys,
                pending: std::collections::VecDeque::new(),
                owed: 0,
                unwiped: 0,
            };
            assert!(io.send_event(post(262_144, reference.clone())));
            assert!(io.send_event(post(5, b"bytes".to_vec())));
        }
        let mut got = Vec::new();
        let mut buf = vec![0u8; 1 << 16];
        for _ in 0..2 {
            let n = peer.recv(&mut buf).expect("an event");
            let body = buf.get(HEADER_LEN..n).expect("a body");
            match px::StreamEvent::decode(body).expect("a StreamEvent").event {
                Some(px::stream_event::Event::WindowPosted(w)) => got.push((w.len, w.window)),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(got[0], (262_144, reference), "the relay post's slot length");
        assert_eq!(
            got[1],
            (5, b"bytes".to_vec()),
            "the inline window, in place"
        );
    }

    /// D37 storage META concurrency. A session hands each META call to its host and goes on reading. The host here
    /// answers neither of two calls until both are running (each waits up to 2 s for the other; a call that waited
    /// in vain answers `ERR_DEADLINE_EXCEEDED`). PRESERVE: both are answered OK, each on its own stream with its own
    /// body. Serving them one at a time on the session thread would time out the first call.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_sessions_meta_calls_run_concurrently_and_each_is_answered_on_its_stream() {
        use proto::response_envelope::Body;
        #[derive(Default)]
        struct Gate {
            arrived: std::sync::Mutex<u32>,
            all: std::sync::Condvar,
        }
        impl MetaServe for Gate {
            fn serve_meta(
                &self,
                _: &ServiceInstanceRef,
                _: u16,
                body: &[u8],
                _: Duration,
            ) -> Result<Zeroizing<Vec<u8>>, MetaFailure> {
                let mut n = self.arrived.lock().unwrap_or_else(|e| e.into_inner());
                *n += 1;
                self.all.notify_all();
                let (n, waited) = self
                    .all
                    .wait_timeout_while(n, Duration::from_secs(2), |n| *n < 2)
                    .unwrap_or_else(|e| e.into_inner());
                if waited.timed_out() && *n < 2 {
                    return Err(MetaFailure::Failed(
                        NvStxError::builder(err::ERR_DEADLINE_EXCEEDED).build(),
                    ));
                }
                Ok(Zeroizing::new(body.to_vec()))
            }
            fn spawn_meta(
                self: Arc<Self>,
                peer: ServiceInstanceRef,
                method: u16,
                body: Zeroizing<Vec<u8>>,
                budget: Duration,
                done: MetaDone,
            ) {
                std::thread::spawn(move || done(self.serve_meta(&peer, method, &body, budget)));
            }
        }
        let (me, peer) = pair("meta-concurrent");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let mut want = std::collections::HashMap::new();
        for body in [b"first".to_vec(), b"second".to_vec()] {
            let id = lb.open_stream().expect("open");
            let env = envelope(meta::method::RESOLVE_READ, body.clone()).encode_to_vec();
            let len = u32::try_from(env.len()).expect("len");
            let req =
                FrameHeader::new(FrameType::Request, 0, id, len, lb.decode_limits()).expect("hdr");
            peer.send(&[&req.encode()[..], &env[..]].concat())
                .expect("request");
            want.insert(id, body);
        }
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let keys = ready_keys();
        let host: Arc<dyn MetaServe> = Arc::new(Gate::default());
        let mut q = MetaInflight::new().expect("the wake pair");
        for _ in 0..2 {
            let Recv::Frame(h, n) = conn.recv(&stop) else {
                panic!("the lb's REQUEST");
            };
            assert!(!conn.feed(h, n));
            let env = proto::Envelope::decode(conn.body(n));
            conn.wipe(n);
            assert!(q.start(&mut conn, h.stream_id(), env, &host, &keys));
        }
        assert_eq!(q.pending, 2, "both calls handed to the host");
        while q.pending > 0 {
            match conn.recv_or_wake(&stop, Some(q.wake.as_fd()), None) {
                Recv::Wake => assert!(q.flush(&mut conn)),
                _ => panic!("only finished calls wake the session"),
            }
        }
        for _ in 0..2 {
            let packet = recv_packet(&peer);
            let (h, body) = frame::decode_datagram(&packet, lb.decode_limits()).expect("frame");
            assert_eq!(h.frame_type(), FrameType::Response);
            let r = decode(body);
            assert_eq!(r.status, RpcStatus::Ok.to_wire(), "{}", code_of(&r));
            let expected = want.remove(&h.stream_id()).expect("one answer per stream");
            assert_eq!(r.body, Some(Body::LbReadPlan(expected)));
        }
    }

    /// Pilot review M2 (XO): a META task that panics never leaves its stream hanging. The host's task panics while it
    /// holds `done`; the stream is answered `ERR_INTERNAL` (status non-OK, no body), and the session's count of
    /// unanswered calls goes back to zero.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_panicking_meta_task_answers_its_stream_err_internal() {
        struct Panics;
        impl MetaServe for Panics {
            fn serve_meta(
                &self,
                _: &ServiceInstanceRef,
                _: u16,
                _: &[u8],
                _: Duration,
            ) -> Result<Zeroizing<Vec<u8>>, MetaFailure> {
                panic!("the adapter panics");
            }
            fn spawn_meta(
                self: Arc<Self>,
                peer: ServiceInstanceRef,
                method: u16,
                body: Zeroizing<Vec<u8>>,
                budget: Duration,
                done: MetaDone,
            ) {
                std::thread::spawn(move || done(self.serve_meta(&peer, method, &body, budget)));
            }
        }
        let (me, peer) = pair("meta-panics");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let id = lb.open_stream().expect("open");
        let env = envelope(meta::method::RESOLVE_READ, b"x".to_vec()).encode_to_vec();
        let len = u32::try_from(env.len()).expect("len");
        let req =
            FrameHeader::new(FrameType::Request, 0, id, len, lb.decode_limits()).expect("hdr");
        peer.send(&[&req.encode()[..], &env[..]].concat())
            .expect("request");
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let host: Arc<dyn MetaServe> = Arc::new(Panics);
        let mut q = MetaInflight::new().expect("the wake pair");
        let Recv::Frame(h, n) = conn.recv(&stop) else {
            panic!("the lb's REQUEST");
        };
        assert!(!conn.feed(h, n));
        let env = proto::Envelope::decode(conn.body(n));
        conn.wipe(n);
        assert!(q.start(&mut conn, h.stream_id(), env, &host, &ready_keys()));
        while q.pending > 0 {
            match conn.recv_or_wake(&stop, Some(q.wake.as_fd()), None) {
                Recv::Wake => assert!(q.flush(&mut conn)),
                _ => panic!("only finished calls wake the session"),
            }
        }
        let packet = recv_packet(&peer);
        let (h, body) = frame::decode_datagram(&packet, lb.decode_limits()).expect("frame");
        assert_eq!((h.frame_type(), h.stream_id()), (FrameType::Response, id));
        let r = decode(body);
        assert_ne!(r.status, RpcStatus::Ok.to_wire());
        assert_eq!(code_of(&r), "ERR_INTERNAL");
        assert!(r.body.is_none());
    }

    /// R4 instrumented cell (lane nv-stx4, XO ruling of 8 November 2026): each META call a session serves on its
    /// concurrent path writes one span line, in the child form under the lb's root span, named by its method as the
    /// lb's child class is, `calls` 1, with the host's time. PRESERVE: a forced `ResolveRead` answered OK is
    /// `meta.resolve_read` `OK`; a forced `LookupCredential` the host fails is `meta.lookup_credential` `FAILED`
    /// (`failed` 1). DENY: an unsampled, unforced success writes nothing (SEAM-18 §3.14 downstream of the root), and
    /// no line holds a byte of a request body.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn each_served_meta_call_writes_one_span_line_under_the_lbs_root_span() {
        use nv_stx_telemetry::trace::{TraceContext, TraceFlags, TraceScope};
        struct Answers;
        impl MetaServe for Answers {
            fn serve_meta(
                &self,
                _: &ServiceInstanceRef,
                method: u16,
                body: &[u8],
                _: Duration,
            ) -> Result<Zeroizing<Vec<u8>>, MetaFailure> {
                std::thread::sleep(Duration::from_millis(2));
                if u32::from(method) == meta::method::LOOKUP_CREDENTIAL {
                    return Err(MetaFailure::Failed(
                        NvStxError::builder(err::ERR_DEADLINE_EXCEEDED).build(),
                    ));
                }
                Ok(Zeroizing::new(body.to_vec()))
            }
            fn spawn_meta(
                self: Arc<Self>,
                peer: ServiceInstanceRef,
                method: u16,
                body: Zeroizing<Vec<u8>>,
                budget: Duration,
                done: MetaDone,
            ) {
                std::thread::spawn(move || done(self.serve_meta(&peer, method, &body, budget)));
            }
        }
        let trace = |dev_forced: bool| {
            TraceContext {
                flags: TraceFlags {
                    dev_forced,
                    ..TraceFlags::default()
                },
                scope: TraceScope::Namespace,
                trace_id: [0xab; 16],
                parent_span_id: [0x12; 8],
                sample_rate_ppm: 0,
            }
            .encode()
            .to_vec()
        };
        let mount = std::env::temp_dir().join(format!("nvstx-meta-spans-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&mount);
        let sink = Arc::new(crate::exec::spans::ExecSpans::default());
        sink.attach(&mount, crate::exec::spans::SPAN_FILE_CAP);
        let (me, peer) = pair("meta-spans");
        let mut lb = ready_machine(Side::Initiator, SessionConfig::default());
        let calls = [
            (
                meta::method::RESOLVE_READ,
                b"canary-body-resolve".to_vec(),
                true,
            ),
            (
                meta::method::LOOKUP_CREDENTIAL,
                b"canary-body-lookup".to_vec(),
                true,
            ),
            (
                meta::method::RESOLVE_READ,
                b"canary-body-unsampled".to_vec(),
                false,
            ),
        ];
        for (method, body, forced) in &calls {
            let id = lb.open_stream().expect("open");
            let mut e = envelope(*method, body.clone());
            e.trace = trace(*forced);
            let env = e.encode_to_vec();
            let len = u32::try_from(env.len()).expect("len");
            let req =
                FrameHeader::new(FrameType::Request, 0, id, len, lb.decode_limits()).expect("hdr");
            peer.send(&[&req.encode()[..], &env[..]].concat())
                .expect("request");
        }
        let mut conn = Conn {
            sock: me,
            session: ready_machine(Side::Acceptor, SessionConfig::default()),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        conn.size_buffer();
        let stop = AtomicBool::new(false);
        let host: Arc<dyn MetaServe> = Arc::new(Answers);
        let mut q = MetaInflight::new().expect("the wake pair");
        q.spans = Some(Arc::clone(&sink));
        for _ in &calls {
            let Recv::Frame(h, n) = conn.recv(&stop) else {
                panic!("the lb's REQUEST");
            };
            assert!(!conn.feed(h, n));
            let env = proto::Envelope::decode(conn.body(n));
            conn.wipe(n);
            assert!(q.start(&mut conn, h.stream_id(), env, &host, &ready_keys()));
        }
        while q.pending > 0 {
            match conn.recv_or_wake(&stop, Some(q.wake.as_fd()), None) {
                Recv::Wake => assert!(q.flush(&mut conn)),
                _ => panic!("only finished calls wake the session"),
            }
        }
        sink.sync();
        let text = std::fs::read_to_string(
            crate::pools::spool::spool_dir(&mount).join(crate::exec::spans::SPAN_FILE),
        )
        .unwrap_or_default();
        let _ = std::fs::remove_dir_all(&mount);
        let mut lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
            .collect();
        lines.sort_by_key(|l| l["op"].as_str().unwrap_or_default().to_owned());
        let summary: Vec<(&str, u64, u64, &str)> = lines
            .iter()
            .map(|l| {
                (
                    l["op"].as_str().unwrap(),
                    l["calls"].as_u64().unwrap(),
                    l["failed"].as_u64().unwrap(),
                    l["status"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            [
                ("meta.lookup_credential", 1, 1, "FAILED"),
                ("meta.resolve_read", 1, 0, "OK"),
            ],
            "{text}"
        );
        let request = nv_stx_types::id::RequestId::from_bytes([0x44; 16])
            .map(|r| r.to_text())
            .unwrap_or_else(|_| "invalid".to_owned());
        for l in &lines {
            assert_eq!(l["svc"], "storage", "{l}");
            assert_eq!(l["request_id"], request.as_str(), "{l}");
            assert_eq!(l["trace_id"], "ab".repeat(16), "{l}");
            assert_eq!(
                l["parent_span_id"],
                "12".repeat(8),
                "the lb's root span: {l}"
            );
            assert!(
                l["duration_ns"].as_u64().unwrap() >= 2_000_000,
                "the host's time: {l}"
            );
        }
        assert!(!text.contains("canary"), "no body byte in a span: {text}");
    }

    /// A Ready-free connection for the send-path tests (no session state is read by a send).
    fn send_conn(tag: &str) -> (Conn, SeqpacketSocket) {
        let (me, peer) = pair(tag);
        let conn = Conn {
            sock: me,
            session: Session::new(Side::Acceptor, SessionConfig::default(), 0),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: usize::MAX,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        (conn, peer)
    }

    fn recv_packet(peer: &SeqpacketSocket) -> Vec<u8> {
        let mut buf = vec![0u8; HEADER_LEN + frame::DEFAULT_MAX_FRAME_BODY as usize + 1];
        let n = peer.recv(&mut buf).expect("recv");
        buf.truncate(n);
        buf
    }

    /// The packet main built for every frame: the header's 24 bytes, then the body.
    fn main_packet(h: &FrameHeader, body: &[u8]) -> Vec<u8> {
        let mut p = h.encode().to_vec();
        p.extend_from_slice(body);
        p
    }

    #[test]
    fn send_frame_bytes_are_mains_for_every_frame_type() {
        let (conn, peer) = send_conn("bytes");
        let body: Vec<u8> = (0..40u8).collect();
        for (ft, stream) in [
            (FrameType::HelloAck, 0),
            (FrameType::HelloFinish, 0),
            (FrameType::Request, 7),
            (FrameType::Response, 7),
            (FrameType::Event, 7),
            (FrameType::Cancel, 7),
            (FrameType::StreamCredit, 7),
            (FrameType::Ping, 0),
            (FrameType::Pong, 0),
            (FrameType::GoAway, 0),
            (FrameType::SessionError, 0),
        ] {
            let h = FrameHeader::new(ft, 0, stream, 40, DecodeLimits::PRE_HELLO).expect("hdr");
            assert!(conn.send_frame(&h, &body), "{ft:?}");
            assert_eq!(recv_packet(&peer), main_packet(&h, &body), "{ft:?}");
        }
    }

    #[test]
    fn a_response_packet_is_wiped_after_its_send() {
        let (conn, peer) = send_conn("wipe");
        let h = FrameHeader::new(
            FrameType::Response,
            END_STREAM,
            7,
            64,
            DecodeLimits::PRE_HELLO,
        )
        .expect("hdr");
        let sent = main_packet(&h, &[0xA5; 64]);
        let mut packet = sent.clone();
        assert!(conn.send_wiped(&h, &mut packet));
        assert_eq!(recv_packet(&peer), sent, "the peer gets the frame");
        assert!(
            packet.iter().all(|b| *b == 0),
            "the packet is zero after the send"
        );
        // a failed send wipes too
        drop(peer);
        let mut packet = sent.clone();
        assert!(!conn.send_wiped(&h, &mut packet));
        assert!(
            packet.iter().all(|b| *b == 0),
            "the packet is zero after a failed send"
        );
    }

    #[cfg(feature = "bed-config-source")]
    #[test]
    fn only_a_get_window_uses_the_reused_buffer() {
        use nv_stx_rpc::proto::exec as px;
        use px::stream_event::Event;
        let ev = |e: Event| px::StreamEvent { event: Some(e) };
        // PRESERVE: a GET window (object bytes only) takes the reused buffer
        assert!(payload_window(&ev(Event::WindowPosted(
            px::WindowPosted::default()
        ))));
        // DENY: every other event, Accepted with its payload-channel token first, keeps its own wiped packet
        let accepted = px::Accepted {
            payload_bind: Some(px::PayloadChannelToken {
                namespace: vec![1; 16],
                token: vec![0xEE; 32],
                ttl_ms: 10_000,
            }),
            ..Default::default()
        };
        for e in [
            Event::Accepted(accepted),
            Event::WindowGrant(px::WindowGrant::default()),
            Event::WindowReleased(px::WindowReleased::default()),
            Event::StreamEnd(px::StreamEnd::default()),
            Event::FinalValidationPermit(px::FinalValidationPermit::default()),
            Event::CompleteParts(px::CompleteParts::default()),
        ] {
            assert!(!payload_window(&ev(e.clone())), "{e:?}");
        }
        assert!(!payload_window(&px::StreamEvent { event: None }));
    }

    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_get_window_frame_is_prosts_encoding() {
        use nv_stx_rpc::proto::exec as px;
        let (conn, peer) = send_conn("window");
        // (seq, logical_offset, window length, crc32c): a full window, a small one and the final short one of an
        // object; every field at its default (prost omits it); multi-byte varints in every field
        let cases: [(u32, u64, usize, u32); 7] = [
            (0, 0, 61_440, 0x1234_5678),
            (1, 61_440, 100, 0x9ABC_DEF0),
            (2, 122_880, 61_440, 7),
            (1_093, 67_153_920, 26_624, 0xFFFF_FFFF),
            (0, 0, 1, 0),
            (u32::MAX, 1 << 40, 127, 128),
            (16_384, u64::MAX, 128, 1),
        ];
        for (seq, logical_offset, n, crc32c) in cases {
            let window: Vec<u8> = (0..n).map(|i| (i % 251) as u8 ^ seq as u8).collect();
            let w = WindowRef {
                seq,
                logical_offset,
                len: u32::try_from(n).expect("len"),
                window: &window,
                crc32c,
            };
            // the oracle: prost's encoding of the same event, as main sent it
            let body = px::StreamEvent {
                event: Some(px::stream_event::Event::WindowPosted(px::WindowPosted {
                    seq,
                    logical_offset,
                    len: w.len,
                    window: window.clone(),
                    crc32c,
                })),
            }
            .encode_to_vec();
            assert_eq!(w.body_len(), body.len(), "case {seq}");
            let mut around = Vec::new();
            let at = w.encode_around(&mut around);
            let mut joined = around[..at].to_vec();
            joined.extend_from_slice(&window);
            joined.extend_from_slice(&around[at..]);
            assert_eq!(joined, body, "case {seq}");
            let h = FrameHeader::new(
                FrameType::Event,
                0,
                7,
                u32::try_from(body.len()).expect("len"),
                DecodeLimits::PRE_HELLO,
            )
            .expect("hdr");
            // the packet on the socket is main's packet for the same header and event, byte for byte
            assert!(conn.send_window(&h, &w));
            assert_eq!(recv_packet(&peer), main_packet(&h, &body), "case {seq}");
            // the reused buffer holds the header and fields only, never the payload
            assert!(conn.send_buf.borrow().len() < HEADER_LEN + 32, "case {seq}");
        }
    }

    /// S6.29 ENOBUFS: a GET window packet stays within [`INLINE_PACKET_SAFE`] whatever the socket and the session
    /// allow. Before the cap, a host whose `wmem_max` let `send_cap` reach the 1 MiB frame bound got a window of
    /// 1 MiB − 64 (512 KiB after the power-of-two round), whose packet needed an order-7 kernel allocation. A session
    /// before HELLO (64 KiB) and a small socket still bind below the cap.
    #[test]
    fn a_get_window_packet_stays_within_the_kernel_safe_size_whatever_the_socket_allows() {
        let bound = usize::try_from(HARD_MAX_FRAME_BODY).expect("bound");
        for send_cap in [
            usize::MAX,
            2 * 128 * 1024 * 1024,
            bound,
            425_952 - HEADER_LEN,
        ] {
            let cap = window_cap_of(bound, send_cap);
            assert!(
                HEADER_LEN + cap + WINDOW_EVENT_OVERHEAD <= INLINE_PACKET_SAFE,
                "send_cap {send_cap}: window cap {cap}"
            );
            // the power-of-two window a GET then takes (serve.rs `inline_window`) is 64 KiB
            assert_eq!(
                1usize << (usize::BITS - 1 - cap.leading_zeros()),
                65_536,
                "send_cap {send_cap}"
            );
        }
        // a lower bound still binds: the 64 KiB pre-HELLO session and a small socket
        assert_eq!(
            window_cap_of(65_536, usize::MAX),
            65_536 - WINDOW_EVENT_OVERHEAD
        );
        assert_eq!(window_cap_of(bound, 40_000), 40_000 - WINDOW_EVENT_OVERHEAD);
    }

    /// Stage 1 (XO GO, 7 November 2026): a GET window at the lb's 256 KiB plan size. DENY: on a socket with the default
    /// send buffer the packet is refused (it exceeds `SO_SNDBUF` − 32), and a session before HELLO caps a window under
    /// 64 KiB. ALLOW: after [`send_cap`]'s raise the same frame crosses in one packet, decodes as prost's `WindowPosted`
    /// with every byte, and passes §3.3's bound.
    #[cfg(feature = "bed-config-source")]
    #[test]
    fn a_256_kib_get_window_crosses_in_one_packet_after_the_sndbuf_raise() {
        use nv_stx_rpc::proto::exec as px;
        let n = 262_144usize;
        let window: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
        let w = WindowRef {
            seq: 3,
            logical_offset: 1 << 20,
            len: u32::try_from(n).expect("len"),
            window: &window,
            crc32c: 9,
        };
        let limits = DecodeLimits {
            max_body: HARD_MAX_FRAME_BODY,
            inline_payload: false,
        };
        let body_len = u32::try_from(w.body_len()).expect("len");
        let h = FrameHeader::new(FrameType::Event, 0, 7, body_len, limits).expect("hdr");
        // DENY: the default buffer refuses the packet
        let (plain, _plain_peer) = send_conn("window-plain");
        assert!(!plain.send_window(&h, &w));
        // ALLOW: after the raise
        let (me, peer) = pair("window-big");
        let cap = send_cap(&me);
        assert!(cap >= w.body_len(), "send cap {cap}");
        let conn = Conn {
            sock: me,
            session: Session::new(Side::Acceptor, SessionConfig::default(), 0),
            started: Instant::now(),
            buf: Zeroizing::new(Vec::new()),
            reading_since: std::cell::Cell::new(None),
            send_short: std::cell::Cell::new(false),
            send_buf: std::cell::RefCell::new(Zeroizing::new(Vec::new())),
            send_cap: cap,
            relay: None,
            relay_slots: None,
            take_fd: false,
            passed_fd: None,
        };
        assert!(conn.send_window(&h, &w));
        let mut buf = vec![0u8; HEADER_LEN + HARD_MAX_FRAME_BODY as usize + 1];
        let got = peer.recv(&mut buf).expect("recv");
        assert_eq!(got, HEADER_LEN + w.body_len());
        let body = &buf[HEADER_LEN..got];
        assert!(nv_stx_rpc::exec::body_within_bound(FrameType::Event, body));
        match px::StreamEvent::decode(body).expect("decode").event {
            Some(px::stream_event::Event::WindowPosted(p)) => {
                assert_eq!((p.seq, p.len, p.crc32c), (3, w.len, 9));
                assert!(p.window == window, "the window's bytes");
            }
            other => panic!("not a window: {other:?}"),
        }
        // DENY: before HELLO the session's 64 KiB bound caps the window, whatever the socket takes
        assert_eq!(conn.window_cap(), 65_536 - WINDOW_EVENT_OVERHEAD);
    }

    /// An exec connection that only records when its answer hook runs.
    #[cfg(feature = "data-path")]
    struct OrderExec(Arc<std::sync::Mutex<Vec<&'static str>>>);

    #[cfg(feature = "data-path")]
    impl ExecConn for OrderExec {
        fn reserve(
            &mut self,
            _: &proto::Envelope,
            _: &nv_stx_rpc::proto::exec::ReserveCredits,
        ) -> proto::ResponseEnvelope {
            unreachable!("not called")
        }
        fn dispatch(
            &mut self,
            _: &proto::Envelope,
            _: &nv_stx_rpc::proto::exec::Dispatch,
            _: nv_stx_rpc::exec::TargetKind,
            _: &mut dyn crate::exec::route_put::StreamIo,
        ) -> proto::ResponseEnvelope {
            unreachable!("not called")
        }
        fn answered(&mut self, _: &proto::Envelope, _: &proto::ResponseEnvelope) {
            self.0.lock().unwrap().push("answered");
        }
    }

    /// SEAM-18 §3.7 (nv-stx3's ruling 4): the S1 hand-over runs after the answer was sent, also when the send failed.
    #[cfg(feature = "data-path")]
    #[test]
    fn an_exec_answer_is_sent_before_it_is_handed_to_the_audit() {
        for ok in [true, false] {
            let log = Arc::new(std::sync::Mutex::new(Vec::new()));
            let mut exec = OrderExec(Arc::clone(&log));
            let sent = send_then_answered(
                |_| {
                    log.lock().unwrap().push("sent");
                    ok
                },
                &mut exec,
                &proto::Envelope::default(),
                &proto::ResponseEnvelope::default(),
            );
            assert_eq!(sent, ok);
            assert_eq!(*log.lock().unwrap(), ["sent", "answered"]);
        }
    }
}
