//! `nv-stx-verifier serve`: `verifier.api` (SEAM-12 0x0040, port 7470, `tls.service`, ALPN `nvid/1`) for a development
//! trust domain (S4.17, WP-D3-17 slice 1).
//!
//! **Feature `dev-host-verifier` only (operator ruling q74 (c), 9 November 2026: the development root stays on its
//! card).** This module is the only place the verifier loads a development root ([`DevRoot::load`]) or issues a leaf
//! from one ([`DevRoot::issue_admitted`]). Run off its card, it needs a copy of that card's root, which q74 (c)
//! forbids, so it is compiled only under that non-default feature, which `xtask dist` refuses; without it `serve` exits 78 with
//! `ID_DEVELOPMENT_MODE_FORBIDDEN` (`main.rs`).
//!
//! ```text
//! nv-stx-verifier serve --dir DEV_ROOT_DIR --node NODE_ID --listen IP[:PORT] --associations FILE [--run-file FILE]
//!     [--member-key FILE] [--journal FILE | --journal-raft DIR] [--time-source host|none] [--heartbeat-ms N] [--device-ttl-ms N] [--service-ttl-ms N]
//! ```
//!
//! `--device-ttl-ms` and `--service-ttl-ms` (each 1000..=259200000, default 72 h; WP-D3-17 L2a, operator ruling q122:
//! the set is `nv_stx_identity::decision::ttl`) are a device and a service decision's validity: a test run's short
//! decisions make the agent's renewal observable (WP-D3-17 L1, L2a). A service decision is also never valid past its
//! device decision or its leaf (INV-ID-09).
//!
//! * **Identity.** `--dir` is a WP-D0-08 development root ([`DevRoot::load`]). At start the verifier draws a fresh
//!   P-256 key and has the root issue its `svc` leaf of role `verifier` for `--node`, the node it runs on. The root, not
//!   this member's signer, issues it (INV-ID-41). A trust domain that is not `dev-*` is refused at start.
//! * **Callers** (INV-ID-44). `--associations` holds the administrator-approved cards, one per line:
//!   `<node_id> <nvfp1 MK fingerprint> <MK key epoch>` (`#` starts a comment). A caller presents its `MK` certificate
//!   alone; any other certificate fails the handshake. The connection then acts only for the `NodeId` of its
//!   association.
//! * **Calls.** Only `OpenChallenge` and `SubmitEvidence` exist in slice 1, both for the caller's own `NodeId` only
//!   (otherwise `ID_DEVICE_ASSOCIATION_MISMATCH`). A challenge is issued for `DevelopmentNone` only, from an in-memory
//!   single-process store (default TTL 120 s), at most 6 per node per 60 s (`ID_VERIFIER_OVERLOADED` beyond).
//!   `SubmitEvidence` takes the challenge (single use), hands the bundle to a fresh keyless `worker` child, and signs
//!   the device decision only through `AdmissionSigner`, whose guard refuses the verifier's own node and any verdict
//!   that is not this member's worker's. No request field carries a verdict.
//! * **Keys.** The leaf key is drawn at start and the member's decision-signing key is drawn at start or read from
//!   `--member-key`; both are held only in this process's memory, and the worker never sees either. `--run-file` (written after the bind) publishes the bound address, the
//!   member ID and the member public key a consumer verifies decisions with.
//! * **Time.** The system clock, as the bed does (development trust domain only; SEAM-06 trusted time is owed).
//!
//! * **Service admission** (WP-D3-17 slice 2, SEAM-13 §3.12, XO ruling (i)). `RequestServiceAdmission` is served only
//!   on a session authenticated by an associated card's `agent` leaf from this development root (an `MK` session gets
//!   `ID_ROLE_MISMATCH`, as does an agent session on `OpenChallenge` or `SubmitEvidence`). It needs a current device
//!   decision this member signed for the agent's node, a role of `DEV_SERVICE_ROLES`, and the service key's proof of
//!   possession, which the keyless worker checks and the development root checks again before it issues the leaf.
//!   The service decision binds the leaf's key and serial and is signed only through `AdmissionSigner::sign_service`.
//!
//! * **The feed on an `MK` session** (S4.17, XO rulings of 13 November 2026). An `MK` session may also call the two
//!   feed reads (`mk_feed_method`, an exact allowlist), and only while its node is associated and unrevoked
//!   (`mk_associated`): the node is in `--associations` (the pin the handshake already enforced) and no entry of this
//!   member's feed revokes it, by node (at the association's `MK` key epoch) or by its device lineage
//!   (`device_lineage`, derived from the trust domain, the node and the key epoch, so every member names the same
//!   lineage with no per-member record). A revoked node is `ID_ROLE_MISMATCH`, as is every other method. The feed
//!   itself is integrity-protected by the member's signature. An open watch is not re-judged.
//! * **Member key.** `--member-key FILE` keeps the decision- and feed-signing key across restarts (PKCS#8, created
//!   0600 when absent, refused unless owned by this process and private), so a bundle naming the member stays valid;
//!   without it the key is drawn at start. The member ID is derived from the public key either way.
//!
//! * **Journal** (S5.4 slice 1, OD-ID-03 (a)). `--journal FILE` keeps this member's revocation-feed entries across
//!   restarts ([`crate::journal`]; created 0600 when absent, refused unless this process's private regular file). An
//!   entry is synced before it is published, and a journal refusal refuses the request that needed it
//!   (`ID_VERIFIER_OVERLOADED`, or a refused associations reload). A journal that does not open refuses the start.
//!   Use it with `--member-key`, so the restarted member's feed verifies under the key its consumers hold.
//! * **Replicated journal** (S5.4 slice 2, OD-ID-03 (a); exclusive with `--journal`). `--journal-raft DIR` keeps the
//!   entries in the replicated journal ([`crate::journal::raft`]: openraft over redb, on its own runtime) as a
//!   one-member group, initialized on the first start and restored on every later one (`DIR` created 0700, its files
//!   0600, each refused unless this process's and private). An entry is published only once committed and applied; an
//!   append not committed within the append timeout refuses the request that needed it, as a file journal refusal
//!   does. A journal that does not start (or holds another trust domain's or cluster's records) refuses the start.
//!
//! Out of slice: the unit, accounts and seccomp (SEAM-19), the journal's transport between members on several cards
//! (OD-ID-03), qualified services and hardware formats.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevRoot, DevRootError, dev_cluster, pop_message};
use nv_stx_identity::decision::signer::AdmissionSigner;
use nv_stx_identity::decision::ttl;
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionKind, DecisionMode, MemberKey, NamespaceScope,
    SelfApprovalGuard, Separation, ServiceScope, ServiceTerms, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::bundle::{BundleWire, open_bundle};
use nv_stx_identity::evidence::wire::{ChallengeWire, encode_challenge};
use nv_stx_identity::evidence::{
    Challenge, ChallengePurpose, ChallengeRequest, ChallengeStore, ChallengeTtl, EvidenceFormat,
    EvidenceRequest, IdCode, MemChallengeStore, ProviderRegistry,
};
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::peer_binding::{leaf_spki, leaf_spki_sha256};
use nv_stx_identity::revocation::{REASON_SUPERSEDED, RevocationEntry, Subject};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_identity::tls::verifier_api::{
    MkPinnedClientVerifier, VerifierCaller, verifier_api_server_config,
};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, OpenChallengeRequest, OpenChallengeResponse,
    RevocationFeedMessage, ServiceAdmissionRequest, ServiceAdmissionResponse,
    SubmitEvidenceRequest, SubmitEvidenceResponse, decode_body, encode_frame,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::feed::FeedLog;
use crate::types::{DEV_CLASS, DEV_SERVICE_ROLES, Role, VerifierTypes};
use crate::worker::{OP_EVIDENCE, OP_SERVICE_POP, WorkerRequest, call_worker};

/// SEAM-12 0x0040 `verifier.api`'s port.
pub(crate) const VERIFIER_API_PORT: u16 = 7470;
/// Request connections served at once; beyond it a new connection waits for a slot.
const MAX_CONNECTIONS: usize = 32;
/// `WatchRevocations` streams held at once, in their own pool (S4.17 (a1), review MED-1): a session that becomes a
/// watch gives its request slot back, so long-lived watches never starve the 32 request slots. A watch beyond this is
/// refused with `ID_VERIFIER_OVERLOADED` and the consumer retries after its backoff.
const MAX_WATCHES: usize = 64;
/// The deadline for writing one frame (review MED-1): a consumer that stops reading loses its session, and its slot.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// Service decisions remembered for `RequestServiceAdmission`'s idempotent retry (review MED-4), one per
/// `(node, role)`; beyond it the oldest is forgotten (a retry of a forgotten one is a new admission).
const MAX_ADMITTED: usize = 256;
/// The TLS handshake deadline.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The deadline for the next frame of an idle connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// SEAM-13 §3.25 `identity.verifier.challenge_burst_count` / `challenge_window_s`.
const CHALLENGE_BURST: usize = 6;
const CHALLENGE_WINDOW_MS: u64 = 60_000;
/// SEAM-13 §3.25 `identity.verifier.queue_max_count`: challenges held at once.
const CHALLENGE_CAPACITY: usize = 512;
/// SEAM-13 §3.17 `WatchRevocations`: the default heartbeat interval (15 s), and the bounds `--heartbeat-ms` takes.
const HEARTBEAT_MS: u64 = 15_000;
const HEARTBEAT_MS_MIN: u64 = 100;
const HEARTBEAT_MS_MAX: u64 = 60_000;
/// The device decision's audience: the service-identity issuer (SEAM-13 §3.10 key 19).
pub(crate) const DEVICE_AUDIENCE: &str = "svc-issuer";
/// A service decision's audience: the service's peers (SEAM-13 §3.10 key 19; §3.15 check 5), and the KMS.
pub(crate) const SERVICE_AUDIENCE: &str = "peers";

/// The parsed command line.
#[derive(Debug)]
pub(crate) struct ServeArgs {
    dir: PathBuf,
    node: NodeId,
    listen: SocketAddr,
    associations: PathBuf,
    run_file: Option<PathBuf>,
    member_key: Option<PathBuf>,
    /// (S5.4) `--journal FILE`: the verifier journal (OD-ID-03 (a), one member).
    journal: Option<PathBuf>,
    /// (S5.4 slice 2) `--journal-raft DIR`: the replicated verifier journal, a one-member group (OD-ID-03 (a));
    /// exclusive with `--journal`.
    journal_raft: Option<PathBuf>,
    time: TimeSource,
    heartbeat: Duration,
    device_ttl_ms: u64,
    service_ttl_ms: u64,
}

/// Where the verifier's challenge and decision times come from (SEAM-13 §6.1 `ID_TIME_UNTRUSTED`, CT-ID-37).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TimeSource {
    /// `--time-source host` (the default): the host clock, admitted for a development trust domain only, as the bed's
    /// system clock (§3.15a); SEAM-06 trusted time is owed.
    Host,
    /// `--time-source none`: no admitted time source. Nothing with a validity window (a challenge, a decision) is
    /// issued: `OpenChallenge` and `SubmitEvidence` answer `ID_TIME_UNTRUSTED`, and the run file says not ready.
    None,
}

impl TimeSource {
    fn parse(s: &str) -> Result<TimeSource, String> {
        match s {
            "host" => Ok(TimeSource::Host),
            "none" => Ok(TimeSource::None),
            _ => Err(format!("--time-source {s}: want host or none")),
        }
    }

    /// The admitted time, or `None` when no source is admitted.
    fn now_ms(self) -> Option<u64> {
        match self {
            TimeSource::Host => Some(now_ms()),
            TimeSource::None => None,
        }
    }
}

/// Parse `serve`'s arguments (after the subcommand).
pub(crate) fn parse_args(args: &[String]) -> Result<ServeArgs, String> {
    let mut kv: HashMap<&str, &str> = HashMap::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let v = it.next().ok_or_else(|| format!("{k} needs a value"))?;
        if ![
            "--dir",
            "--node",
            "--listen",
            "--associations",
            "--run-file",
            "--member-key",
            "--journal",
            "--journal-raft",
            "--time-source",
            "--heartbeat-ms",
            "--device-ttl-ms",
            "--service-ttl-ms",
        ]
        .contains(&k.as_str())
        {
            return Err(format!("unknown argument {k}"));
        }
        if kv.insert(k.as_str(), v.as_str()).is_some() {
            return Err(format!("{k} given twice"));
        }
    }
    let need = |k: &str| kv.get(k).copied().ok_or_else(|| format!("{k} is required"));
    // (S5.4 slice 2) one journal: the file or the replicated one, never both
    if kv.contains_key("--journal") && kv.contains_key("--journal-raft") {
        return Err("--journal and --journal-raft are mutually exclusive".into());
    }
    let listen = need("--listen")?;
    let listen = listen
        .parse::<SocketAddr>()
        .or_else(|_| {
            listen
                .parse::<std::net::IpAddr>()
                .map(|ip| SocketAddr::new(ip, VERIFIER_API_PORT))
        })
        .map_err(|_| format!("--listen {listen}: not IP[:PORT]"))?;
    // SEAM-12 INV-NET-01: never a wildcard or unspecified address.
    if listen.ip().is_unspecified() {
        return Err("--listen: an unspecified address is refused (SEAM-12 INV-NET-01)".into());
    }
    let heartbeat = match kv.get("--heartbeat-ms") {
        None => HEARTBEAT_MS,
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (HEARTBEAT_MS_MIN..=HEARTBEAT_MS_MAX).contains(n))
            .ok_or_else(|| {
                format!("--heartbeat-ms {v}: not {HEARTBEAT_MS_MIN}..={HEARTBEAT_MS_MAX}")
            })?,
    };
    let ttl = |flag: &str, default: u64, min: u64, max: u64| match kv.get(flag) {
        None => Ok(default),
        Some(v) => v
            .parse::<u64>()
            .ok()
            .filter(|n| (min..=max).contains(n))
            .ok_or_else(|| format!("{flag} {v}: not {min}..={max}")),
    };
    let device_ttl_ms = ttl(
        "--device-ttl-ms",
        ttl::DEVICE_TTL_DEFAULT_MS,
        ttl::DEVICE_TTL_MIN_MS,
        ttl::DEVICE_TTL_MAX_MS,
    )?;
    let service_ttl_ms = ttl(
        "--service-ttl-ms",
        ttl::SERVICE_TTL_DEFAULT_MS,
        ttl::SERVICE_TTL_MIN_MS,
        ttl::SERVICE_TTL_MAX_MS,
    )?;
    Ok(ServeArgs {
        dir: PathBuf::from(need("--dir")?),
        node: NodeId::parse_text(need("--node")?).map_err(|_| "--node: not a NodeId".to_owned())?,
        listen,
        associations: PathBuf::from(need("--associations")?),
        run_file: kv.get("--run-file").map(PathBuf::from),
        member_key: kv.get("--member-key").map(PathBuf::from),
        journal: kv.get("--journal").map(PathBuf::from),
        journal_raft: kv.get("--journal-raft").map(PathBuf::from),
        time: kv
            .get("--time-source")
            .map_or(Ok(TimeSource::Host), |s| TimeSource::parse(s))?,
        heartbeat: Duration::from_millis(heartbeat),
        device_ttl_ms,
        service_ttl_ms,
    })
}

/// One approved card.
#[derive(Debug, Clone, Copy)]
struct Association {
    pin: MgmtPin,
    key_epoch: u64,
}

fn parse_associations(text: &str) -> Result<Vec<Association>, String> {
    let mut out: Vec<Association> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        let [node, fp, epoch] = f.as_slice() else {
            return Err(format!("associations line {}: want 3 fields", i + 1));
        };
        let node_id =
            NodeId::parse_text(node).map_err(|_| format!("associations line {}: node", i + 1))?;
        let fingerprint = NodeFingerprint::parse_display(fp)
            .map_err(|_| format!("associations line {}: fingerprint", i + 1))?;
        let key_epoch = epoch
            .parse::<u64>()
            .ok()
            .filter(|e| *e > 0)
            .ok_or_else(|| format!("associations line {}: key epoch", i + 1))?;
        if out.iter().any(|a| a.pin.node_id == node_id) {
            return Err(format!("associations line {}: node listed twice", i + 1));
        }
        out.push(Association {
            pin: MgmtPin {
                node_id,
                fingerprint,
            },
            key_epoch,
        });
    }
    Ok(out)
}

fn now_ms() -> u64 {
    #[allow(
        clippy::disallowed_methods,
        reason = "S4.17 slice 1: the development verifier's challenge and decision times; a dev trust domain only, as the bed's system clock (SEAM-13 §3.15a); SEAM-06 trusted time is owed"
    )]
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn random16(rng: &SystemRandom) -> Result<[u8; 16], String> {
    loop {
        let mut b = [0u8; 16];
        rng.fill(&mut b)
            .map_err(|_| "random unavailable".to_owned())?;
        if b.iter().any(|x| *x != 0) {
            return Ok(b);
        }
    }
}

fn hex(b: &[u8]) -> String {
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// Everything a connection's calls share.
struct State {
    host: [u8; 16],
    member_id: [u8; 16],
    member_public: Vec<u8>,
    trust_domain: String,
    /// The development root: the issuer of the leaves a service admission grants (INV-ID-41: never this member's
    /// signer).
    root: DevRoot,
    callers: Arc<MkPinnedClientVerifier>,
    /// Each associated node's `MK` key epoch; replaced whole by [`reload_associations`] (taken after `feed`).
    epochs: RwLock<HashMap<[u8; 16], u64>>,
    store: Mutex<MemChallengeStore<VerifierTypes>>,
    opened: Mutex<HashMap<[u8; 16], VecDeque<u64>>>,
    signer: AdmissionSigner<VerifierTypes>,
    worker_exe: PathBuf,
    rng: SystemRandom,
    time: TimeSource,
    /// The revocation feed and the generation clock every decision draws from (one lock: a re-admission's entry and
    /// its decision are one step).
    feed: Mutex<FeedLog>,
    /// Woken after every feed append, for `WatchRevocations`.
    feed_changed: Notify,
    heartbeat: Duration,
    /// A device decision's validity (`--device-ttl-ms`, default 72 h).
    device_ttl_ms: u64,
    /// A service decision's longest validity (`--service-ttl-ms`, default 72 h).
    service_ttl_ms: u64,
    /// The feed's `cluster_id`: the development cluster of this verifier's node (each development card is its own
    /// cluster, OD-ID-17 Q4, so the trust domain's one feed names the verifier's).
    feed_cluster: [u8; 16],
    /// The `WatchRevocations` slot pool ([`MAX_WATCHES`]).
    watches: Arc<Semaphore>,
    /// The current service decision per `(node, role)`, for the idempotent retry (review MED-4). Locked only while the
    /// feed lock is held, so a retry and a re-admission are ordered with the feed.
    admitted: Mutex<HashMap<([u8; 16], u16), Admitted>>,
}

/// S4.17 (XO rulings, 13 November 2026): the methods an `MK` session may call beyond `OpenChallenge` and
/// `SubmitEvidence`, an exact allowlist: the two revocation-feed reads, and only for an associated, unrevoked node
/// ([`mk_associated`]). Every other method stays `ID_ROLE_MISMATCH` on an `MK` session.
fn mk_feed_method(m: &Message) -> bool {
    matches!(
        m,
        Message::GetRevocationSnapshot(_) | Message::WatchRevocations(_)
    )
}

/// The device lineage (SEAM-13 §3.10 key 3) of `node` under `MK` key epoch `key_epoch` in `trust_domain`: one per
/// device, stable across renewals, new on an `MK` rotation (the epoch) or a domain change, and the same at every member
/// (derived, never drawn), so the `MK` feed gate reads a lineage revocation from the shared association alone.
fn device_lineage(trust_domain: &str, node: &[u8; 16], key_epoch: u64) -> [u8; 16] {
    let mut c = digest::Context::new(&digest::SHA256);
    c.update(b"nv-stx/dev-device-lineage/v1\0");
    c.update(trust_domain.as_bytes());
    c.update(&[0]);
    c.update(node);
    c.update(&key_epoch.to_be_bytes());
    let d = c.finish();
    let mut id = [0u8; 16];
    id.copy_from_slice(d.as_ref().get(..16).unwrap_or(&[1; 16]));
    // an AdmissionId is never all zero (random16's rule)
    if id == [0; 16] {
        id[15] = 1;
    }
    id
}

/// Whether an `MK` session for `node` may read the feed: `node` is associated (its key epoch is in `epochs`, the
/// `--associations` pin the handshake enforced) and no entry of `feed` revokes it, by node at that epoch or by its
/// device lineage. No per-member admission state is consulted, so every member of a multi-voter feed answers alike.
fn mk_associated(
    trust_domain: &str,
    epochs: &HashMap<[u8; 16], u64>,
    feed: &FeedLog,
    node: &[u8; 16],
) -> bool {
    // SEAM-13 INV-ID-44: an MK session reads the feed only for an administrator-associated node no feed entry revokes
    epochs.get(node).is_some_and(|&epoch| {
        !feed.revokes_node(node, epoch, &device_lineage(trust_domain, node, epoch))
    })
}

/// [`mk_associated`] for `node` over `state`'s feed lock.
fn mk_associated_now(state: &State, node: &[u8; 16]) -> bool {
    state.feed.lock().is_ok_and(|f| {
        state
            .epochs
            .read()
            .is_ok_and(|e| mk_associated(&state.trust_domain, &e, &f, node))
    })
}

/// The associated `MK` key epoch of `node`; `None` when it is not associated (or the lock is poisoned: fail closed).
fn epoch_of(state: &State, node: &[u8; 16]) -> Option<u64> {
    state.epochs.read().ok()?.get(node).copied()
}

/// The key epoch an `MK` session acts at: its node's associated epoch, only while the pin the handshake authenticated
/// is still an approved association. `None` (fail closed) when an approved rotation replaced the pin, or on a poisoned
/// lock. [`reload_associations`] replaces the pins under the `epochs` write lock, so this read sees the pins and the
/// epochs of one reload.
fn mk_session_epoch(state: &State, pin: &MgmtPin) -> Option<u64> {
    let epochs = state.epochs.read().ok()?;
    session_epoch(&epochs, &state.callers.associations(), pin)
}

/// [`mk_session_epoch`] over the read state. (SEAM-13 §3.5) After an approved `MK` rotation the old `MK` is ignored:
/// a session it opened before the approval gets no challenge and no decision, at either epoch.
fn session_epoch(
    epochs: &HashMap<[u8; 16], u64>,
    current: &[MgmtPin],
    pin: &MgmtPin,
) -> Option<u64> {
    if !current.contains(pin) {
        return None;
    }
    epochs.get(pin.node_id.as_bytes()).copied()
}

/// Re-reads the administrator-approved associations (S5.5 slice 2: the out-of-band approval of an `MK` recovery
/// rotation, SEAM-13 §3.5; the XO's MINOR (b), 15 November 2026). A node whose key epoch rose gets a `Node` feed entry
/// revoking every decision below the new epoch, appended before the new fingerprint is accepted, so the old epoch's
/// device and service decisions are revoked and the next `SubmitEvidence` draws a fresh lineage at the new epoch. The
/// whole reload is refused, nothing changed, when an epoch would fall, a fingerprint changes without its epoch, or the
/// feed has no room. Returns the nodes rotated, with their new epochs.
fn reload_associations(
    state: &State,
    text: &str,
    now_ms: u64,
) -> Result<Vec<([u8; 16], u64)>, String> {
    let assoc = parse_associations(text)?;
    let mut feed = state.feed.lock().map_err(|_| "feed lock".to_owned())?;
    let mut epochs = state.epochs.write().map_err(|_| "epochs lock".to_owned())?;
    let rotated = apply_associations(
        &assoc,
        &mut feed,
        &mut epochs,
        &state.callers.associations(),
        || random16(&state.rng).map_err(|_| "entropy".to_owned()),
        state.member_id,
        now_ms,
    )?;
    state
        .callers
        .set_associations(assoc.iter().map(|a| a.pin).collect());
    drop(epochs);
    drop(feed);
    state.feed_changed.notify_waiters();
    Ok(rotated)
}

/// [`reload_associations`] over the locked feed and epochs: checks every rule first, then appends one `Node` entry per
/// rotated node and replaces `epochs`; on any refusal nothing changed.
fn apply_associations(
    assoc: &[Association],
    feed: &mut FeedLog,
    epochs: &mut HashMap<[u8; 16], u64>,
    current: &[MgmtPin],
    mut draw_id: impl FnMut() -> Result<[u8; 16], String>,
    issued_by: [u8; 16],
    now_ms: u64,
) -> Result<Vec<([u8; 16], u64)>, String> {
    let old_pins: HashMap<[u8; 16], NodeFingerprint> = current
        .iter()
        .map(|p| (*p.node_id.as_bytes(), p.fingerprint))
        .collect();
    let mut rotated = Vec::new();
    for a in assoc {
        let node = *a.pin.node_id.as_bytes();
        let Some(&old) = epochs.get(&node) else {
            continue;
        };
        // SEAM-13 INV-ID-12: an MK key epoch never falls, and a new fingerprint needs a new epoch (§3.5)
        if a.key_epoch < old {
            return Err(format!("associations: {} key epoch falls", a.pin.node_id));
        }
        let same_fp = old_pins.get(&node).is_some_and(|f| *f == a.pin.fingerprint);
        if a.key_epoch == old && !same_fp {
            return Err(format!(
                "associations: {} changes its fingerprint without a new key epoch",
                a.pin.node_id
            ));
        }
        if a.key_epoch > old {
            rotated.push((node, a.key_epoch));
        }
    }
    let subjects: Vec<Subject> = rotated
        .iter()
        .map(|(node, e)| Subject::Node {
            node_id: *node,
            below_key_epoch: Some(*e),
        })
        .collect();
    if subjects.iter().any(|s| !feed.has_room(s)) {
        return Err("associations: the revocation feed is full".to_owned());
    }
    let mut ids = Vec::with_capacity(subjects.len());
    for _ in &subjects {
        ids.push(draw_id()?);
    }
    // (SEAM-13 §3.5) The old epoch's decisions are revoked before the new fingerprint is accepted
    for (subject, id) in subjects.into_iter().zip(ids) {
        let generation = feed.draw(now_ms);
        // (S5.4) a journal refusal refuses the reload with the epochs unchanged; an entry already appended stays (it
        // only revokes, so the node is refused until the reload is retried)
        feed.append(RevocationEntry {
            id,
            subject,
            reason: REASON_SUPERSEDED,
            effective_generation: generation,
            effective_from_ms: now_ms,
            issued_by,
        })
        .map_err(|e| format!("associations: {e}"))?;
    }
    *epochs = assoc
        .iter()
        .map(|a| (*a.pin.node_id.as_bytes(), a.key_epoch))
        .collect();
    Ok(rotated)
}

/// Reloads `path` on every SIGHUP (the administrator's approval step); a refused reload is logged and changes nothing.
fn spawn_reload_on_hangup(state: Arc<State>, path: PathBuf) -> Result<(), String> {
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
        .map_err(|e| format!("SIGHUP handler: {e}"))?;
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            let r = std::fs::read_to_string(&path)
                .map_err(|e| format!("associations: {e}"))
                .and_then(|t| reload_associations(&state, &t, now_ms()));
            match r {
                Ok(rotated) => {
                    for (node, epoch) in &rotated {
                        tracing::warn!(
                            node = %hex(node),
                            key_epoch = epoch,
                            "verifier.api: an MK rotation approved: the node's decisions below the new key epoch are revoked"
                        );
                    }
                    tracing::info!(
                        rotated = rotated.len(),
                        "verifier.api: associations reloaded"
                    );
                }
                Err(e) => {
                    tracing::error!(error = %e, "verifier.api: associations reload refused; unchanged")
                }
            }
        }
    });
    Ok(())
}

/// A service decision as `RequestServiceAdmission` returned it, and what makes a retry the same request.
struct Admitted {
    service_key: Vec<u8>,
    device_admission_id: [u8; 16],
    config_generation: u64,
    generation: u64,
    not_after_ms: u64,
    /// Until when an identical request is a retry answered with this decision ([`retry_until`]).
    retry_until_ms: u64,
    reply: ServiceAdmissionResponse,
}

/// Until when an identical request is a retry of the one that made a decision issued at `issued_at_ms` and valid until
/// `not_after_ms` (review MED-4), so it gets that decision again: the first half of its lifetime. A renewal (the agent's,
/// at 2/3, WP-D3-17 L2a) is past it and gets a new decision.
fn retry_until(issued_at_ms: u64, not_after_ms: u64) -> u64 {
    issued_at_ms.saturating_add(not_after_ms.saturating_sub(issued_at_ms) / 2)
}

/// A service decision's `not_after` (SEAM-13 INV-ID-09): `now_ms` + the service TTL, never past the device decision's
/// `not_after` or the leaf's (`leaf_not_after_s`, seconds).
fn service_not_after(
    now_ms: u64,
    ttl_ms: u64,
    device_not_after_ms: u64,
    leaf_not_after_s: u64,
) -> u64 {
    now_ms
        .saturating_add(ttl_ms)
        .min(device_not_after_ms)
        .min(leaf_not_after_s.saturating_mul(1000))
}

/// WP-D3-17 L2a (the lead's ruling on the supersede finding): whether a new decision for a `(node, role)` whose remembered
/// decision is `prev` supersedes the earlier ones (a `Service` feed entry below the new generation). Only a new key does:
/// a renewal of the same key appends nothing, so a role (or a peer) still holding the previous decision is not refused
/// before it adopts the renewal, and the previous decision runs out at its own not_after. With nothing remembered (the
/// first admission, or after a restart: the memory is not journalled, OD-ID-03) nothing is superseded either; an older
/// decision then runs out at its own not_after.
fn supersedes(prev: Option<&Admitted>, service_key: &[u8]) -> bool {
    prev.is_some_and(|a| a.service_key != service_key)
}

/// WP-D3-17 L2a: no service decision for a node the feed revokes at its `MK` key epoch, or in a device lineage it
/// revokes (§3.10 key 3); `ID_ADMISSION_REVOKED`.
fn service_admission_revoked(
    feed: &FeedLog,
    node: &[u8; 16],
    key_epoch: u64,
    lineage: &[u8; 16],
) -> Result<(), IdCode> {
    // SEAM-13 INV-ID-11: a revoked node or lineage gets no new service decision, so its held ones run out
    if feed.revokes_node(node, key_epoch, lineage) {
        return Err(IdCode::AdmissionRevoked);
    }
    Ok(())
}

/// The verifier's own `verifier` leaf from the development root, with its in-memory key.
fn issue_leaf(root: &DevRoot, host: &NodeId, rng: &SystemRandom) -> Result<CertifiedKey, String> {
    let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .map_err(|_| "leaf key".to_owned())?;
    let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, doc.as_ref())
        .map_err(|_| "leaf key".to_owned())?;
    let nonce = root.nonce().map_err(|e| format!("dev root nonce: {e}"))?;
    let msg = pop_message(root.trust_domain(), host, ServiceRole::Verifier, &nonce);
    let pop = key.sign(rng, &msg).map_err(|_| "leaf proof".to_owned())?;
    let leaf = root
        .issue(
            key.public_key().as_ref(),
            pop.as_ref(),
            host,
            ServiceRole::Verifier,
            &nonce,
            // The transport leaf only (dev domain, §3.15a), also under `--time-source none`: the listener stays up
            // so a caller reads `ID_TIME_UNTRUSTED` rather than a dead port; no admission artefact uses this time.
            IssueTime(now_ms() / 1000),
        )
        .map_err(|e| format!("dev root issue: {e}"))?;
    let signing = rustls::crypto::aws_lc_rs::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
        PrivatePkcs8KeyDer::from(doc.as_ref().to_vec()),
    ))
    .map_err(|e| format!("leaf key: {e}"))?;
    Ok(CertifiedKey::new(vec![leaf.cert_der], signing))
}

/// The member ID a public key names: SHA-256 over a label and the key, its first 16 bytes (never all zero), so a member
/// restarted with its `--member-key` is the same member a bundle lists.
fn member_id_of(public: &[u8]) -> [u8; 16] {
    let mut c = digest::Context::new(&digest::SHA256);
    c.update(b"nv-stx/dev-verifier-member-id/v1\0");
    c.update(public);
    let d = c.finish();
    let mut id = [0u8; 16];
    id.copy_from_slice(d.as_ref().get(..16).unwrap_or(&[1; 16]));
    if id == [0; 16] {
        id[15] = 1;
    }
    id
}

/// Upper bound on a member key file (a P-256 PKCS#8 document is about 140 bytes).
const MEMBER_KEY_MAX: u64 = 4096;

/// The member signing key at `path`: read when the file exists (a regular file, never a symlink, owned by this process
/// and not readable by group or others), otherwise drawn and written there 0600 with `create_new` (a racing creator
/// or a planted link fails the start).
fn load_member_key(path: &Path, rng: &SystemRandom) -> Result<EcdsaKeyPair, String> {
    use std::io::{Read as _, Write as _};
    use std::os::unix::fs::{MetadataExt as _, OpenOptionsExt as _};
    let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
    let err = |what: &str| format!("member key {}: {what}", path.display());
    match std::fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let doc = EcdsaKeyPair::generate_pkcs8(alg, rng).map_err(|_| err("generate"))?;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| err(&e.to_string()))?;
            f.write_all(doc.as_ref())
                .and_then(|()| f.sync_all())
                .map_err(|e| err(&e.to_string()))?;
            EcdsaKeyPair::from_pkcs8(alg, doc.as_ref()).map_err(|_| err("generated key"))
        }
        Err(e) => Err(err(&e.to_string())),
        Ok(l) if !l.file_type().is_file() => Err(err("not a regular file")),
        Ok(l) => {
            let f = std::fs::File::open(path).map_err(|e| err(&e.to_string()))?;
            let m = f.metadata().map_err(|e| err(&e.to_string()))?;
            // the opened file is the one checked (no swap between the lstat and the open)
            if (m.dev(), m.ino()) != (l.dev(), l.ino()) || !m.is_file() {
                return Err(err("changed while opening"));
            }
            // SEAM-13 INV-ID-58: a private key file is used only when this process owns it, through the store's rule
            nv_stx_identity::keystore::check_owned_by_process(&m)
                .map_err(|e| err(&e.to_string()))?;
            if m.mode() & 0o077 != 0 {
                return Err(err("readable by group or others"));
            }
            let mut bytes = Vec::new();
            f.take(MEMBER_KEY_MAX + 1)
                .read_to_end(&mut bytes)
                .map_err(|e| err(&e.to_string()))?;
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MEMBER_KEY_MAX {
                return Err(err("too large"));
            }
            EcdsaKeyPair::from_pkcs8(alg, &bytes).map_err(|_| err("not a P-256 PKCS#8 key"))
        }
    }
}

fn write_run_file(
    path: &Path,
    addr: SocketAddr,
    s: &State,
    member_public: &[u8],
) -> Result<(), String> {
    // `ID_TIME_UNTRUSTED` means readiness false (SEAM-13 §6.1; CT-ID-37 "roles not ready").
    let ready = match s.time {
        TimeSource::Host => "ready=true\n".to_owned(),
        TimeSource::None => "ready=false\nnot_ready_reason=ID_TIME_UNTRUSTED\n".to_owned(),
    };
    let text = format!(
        "listen={addr}\nmember_id={}\nmember_public_key={}\ntrust_domain={}\n{ready}feed_cluster_id={}\n",
        hex(&s.member_id),
        hex(member_public),
        s.trust_domain,
        hex(&s.feed_cluster),
    );
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("run file: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("run file: {e}"))
}

/// Start `serve`: everything that can fail before the first connection is checked here.
pub(crate) async fn run(args: ServeArgs, worker_exe: PathBuf) -> Result<(), String> {
    let root = DevRoot::load(&args.dir).map_err(|e| format!("dev root: {e}"))?;
    // SEAM-13 INV-ID-45: this verifier serves DevelopmentNone, so only a development trust domain.
    if !is_dev_trust_domain(root.trust_domain()) {
        return Err(format!(
            "{}: not a development trust domain",
            root.trust_domain()
        ));
    }
    let text =
        std::fs::read_to_string(&args.associations).map_err(|e| format!("associations: {e}"))?;
    let assoc = parse_associations(&text)?;
    let rng = SystemRandom::new();
    let leaf = Arc::new(issue_leaf(&root, &args.node, &rng)?);
    // XO ruling (i): the associated cards' `agent` leaves from this development root are callers too, for
    // RequestServiceAdmission only.
    let callers = Arc::new(
        MkPinnedClientVerifier::new(assoc.iter().map(|a| a.pin).collect())
            .with_agent_root(&root.certificate(), root.trust_domain())
            .map_err(|e| format!("agent root: {e}"))?,
    );
    let tls =
        verifier_api_server_config(leaf, Arc::clone(&callers)).map_err(|e| format!("tls: {e}"))?;
    let member_key = match &args.member_key {
        Some(p) => load_member_key(p, &rng)?,
        None => EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
            .map_err(|_| "member key".to_owned())?,
    };
    let member_public = member_key.public_key().as_ref().to_vec();
    let member_id = member_id_of(&member_public);
    let host = *args.node.as_bytes();
    let feed_cluster = *dev_cluster(&args.node)
        .map_err(|e| format!("feed cluster: {e}"))?
        .as_bytes();
    // (S5.4) with a journal, every entry this member published before is served again (feed.rs, "The journal")
    let feed = match (&args.journal, &args.journal_raft) {
        (Some(p), _) => {
            let (journal, entries) =
                crate::journal::Journal::open(p, root.trust_domain(), feed_cluster)
                    .map_err(|e| e.to_string())?;
            FeedLog::restore(
                root.trust_domain(),
                feed_cluster,
                now_ms(),
                journal,
                entries,
            )
        }
        // (S5.4 slice 2) the replicated journal, a one-member group: every committed entry, in commit order
        (None, Some(d)) => {
            let (journal, entries) =
                crate::journal::raft::ReplicatedJournal::open(d, root.trust_domain(), feed_cluster)
                    .map_err(|e| e.to_string())?;
            FeedLog::restore(
                root.trust_domain(),
                feed_cluster,
                now_ms(),
                journal,
                entries,
            )
        }
        (None, None) => FeedLog::new(root.trust_domain(), feed_cluster, now_ms()),
    };
    let ttl = ChallengeTtl::from_secs(ChallengeTtl::DEFAULT_S).ok_or("challenge ttl")?;
    let state = Arc::new(State {
        host,
        member_id,
        member_public: member_public.clone(),
        trust_domain: root.trust_domain().to_owned(),
        root,
        callers,
        epochs: RwLock::new(
            assoc
                .iter()
                .map(|a| (*a.pin.node_id.as_bytes(), a.key_epoch))
                .collect(),
        ),
        store: Mutex::new(MemChallengeStore::new(CHALLENGE_CAPACITY, ttl)),
        opened: Mutex::new(HashMap::new()),
        // SEAM-13 INV-ID-41: the guard (also INV-ID-02) knows this member's node, its own identity and its worker.
        signer: AdmissionSigner::new(
            SelfApprovalGuard::new(host, (host, Role::Signer), (host, Role::Worker)),
            member_id,
            member_key,
        ),
        worker_exe,
        rng,
        time: args.time,
        feed: Mutex::new(feed),
        feed_changed: Notify::new(),
        heartbeat: args.heartbeat,
        device_ttl_ms: args.device_ttl_ms,
        service_ttl_ms: args.service_ttl_ms,
        feed_cluster,
        watches: Arc::new(Semaphore::new(MAX_WATCHES)),
        admitted: Mutex::new(HashMap::new()),
    });
    // SEAM-12 INV-NET-05: interim, as the lb's lb.s3 until the Binder's IP half, a tokio listener on the one
    // configured address of the Management plane.
    let listener = TcpListener::bind(args.listen)
        .await
        .map_err(|e| format!("bind {}: {e}", args.listen))?;
    let addr = listener.local_addr().map_err(|e| format!("bind: {e}"))?;
    if let Some(p) = &args.run_file {
        write_run_file(p, addr, &state, &member_public)?;
    }
    spawn_reload_on_hangup(Arc::clone(&state), args.associations.clone())?;
    tracing::info!(listen = %addr, trust_domain = %state.trust_domain, "verifier.api serving");
    if state.time == TimeSource::None {
        tracing::warn!(
            code = IdCode::TimeUntrusted.as_str(),
            "verifier.api not ready: no admitted time source, no challenge or decision is issued"
        );
    }
    let acceptor = TlsAcceptor::from(Arc::new(tls));
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(permit) = Arc::clone(&slots).acquire_owned().await else {
            return Err("connection slots closed".into());
        };
        let (tcp, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(error = %e, "verifier.api accept failed");
                continue;
            }
        };
        let (acceptor, state) = (acceptor.clone(), Arc::clone(&state));
        tokio::spawn(async move {
            // the permit goes with the session: released at its end, or when it becomes a watch
            if let Err(e) = connection(acceptor, state, tcp, permit).await {
                tracing::warn!(peer = %peer, reason = e, "verifier.api connection closed");
            }
        });
    }
}

/// The caller a handshake authenticated.
struct Caller {
    node: [u8; 16],
    kind: CallerKind,
}

/// What the session may call (SEAM-13 INV-ID-44).
enum CallerKind {
    /// An `MK` session, with its public point and the pin its handshake matched: `OpenChallenge` and
    /// `SubmitEvidence`, each only while that pin is still associated ([`mk_session_epoch`]).
    Mk(Vec<u8>, MgmtPin),
    /// The card's `agent` leaf: `RequestServiceAdmission` and the feed.
    Agent,
    /// An `lb` or `storage` leaf (S4.17 (a1)): the feed only.
    FeedReader,
}

fn unix_now() -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_millis(now_ms()))
}

async fn connection(
    acceptor: TlsAcceptor,
    state: Arc<State>,
    tcp: TcpStream,
    permit: OwnedSemaphorePermit,
) -> Result<(), &'static str> {
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "handshake timeout")?
        .map_err(|_| "handshake failed")?;
    let caller = {
        let (_, conn) = tls.get_ref();
        let certs = conn.peer_certificates().ok_or("no client certificate")?;
        // SEAM-13 INV-ID-44: the connection acts only for its association's NodeId.
        match state.callers.caller(certs, unix_now()) {
            Some(VerifierCaller::Mk(pin)) => {
                let spki = certs
                    .first()
                    .and_then(|c| leaf_spki(c.as_ref()))
                    .ok_or("MK key")?;
                let point = spki.get(spki.len().saturating_sub(65)..).ok_or("MK key")?;
                Caller {
                    node: *pin.node_id.as_bytes(),
                    kind: CallerKind::Mk(point.to_vec(), pin),
                }
            }
            Some(VerifierCaller::Agent(node)) => Caller {
                node: *node.as_bytes(),
                kind: CallerKind::Agent,
            },
            // the handshake admits no other `svc` role (verifier_api::FEED_READER_ROLES)
            Some(VerifierCaller::FeedReader(node, _)) => Caller {
                node: *node.as_bytes(),
                kind: CallerKind::FeedReader,
            },
            None => return Err("not an associated caller"),
        }
    };
    loop {
        let mut head = [0u8; HEADER_LEN];
        match tokio::time::timeout(IDLE_TIMEOUT, tls.read_exact(&mut head)).await {
            Err(_) => return Ok(()),
            Ok(Err(_)) => return Ok(()),
            Ok(Ok(_)) => {}
        }
        let header = match FrameHeader::decode(&head) {
            Ok(h) if h.frame_type.is_request() => h,
            Ok(h) => return refuse_and_close(&mut tls, h.request_id, "frame type").await,
            Err(_) => return refuse_and_close(&mut tls, 0, "frame header").await,
        };
        let mut body = vec![0u8; usize::try_from(header.body_len).unwrap_or(0)];
        tokio::time::timeout(IDLE_TIMEOUT, tls.read_exact(&mut body))
            .await
            .map_err(|_| "body timeout")?
            .map_err(|_| "body read")?;
        // SEAM-13 INV-ID-44: an MK session makes OpenChallenge and SubmitEvidence, and (S4.17) the feed reads of
        // mk_feed_method only while its node is associated and unrevoked (mk_associated); an agent-leaf session
        // RequestServiceAdmission (XO ruling (i)) and the feed; an lb, storage or kms leaf only the feed
        // (FEED_READER_ROLES). Every other pairing is ID_ROLE_MISMATCH.
        let decoded = decode_body(&header, &body);
        let feed_reader = match &caller.kind {
            CallerKind::Agent | CallerKind::FeedReader => true,
            CallerKind::Mk(..) => {
                decoded.as_ref().is_ok_and(mk_feed_method)
                    && mk_associated_now(&state, &caller.node)
            }
        };
        let reply = match (decoded, &caller.kind) {
            (Ok(Message::OpenChallenge(r)), CallerKind::Mk(_, pin)) => {
                open_challenge(&state, &caller, pin, &r)
            }
            (Ok(Message::SubmitEvidence(r)), CallerKind::Mk(mk, pin)) => {
                submit_evidence(Arc::clone(&state), &caller, mk.clone(), pin, r).await
            }
            (Ok(Message::ServiceAdmission(r)), CallerKind::Agent) => {
                request_service_admission(Arc::clone(&state), &caller, r).await
            }
            // §3.16/§3.17 task 2: the feed is served to `svc` identities, and (S4.17) to an associated node's MK
            (Ok(Message::GetRevocationSnapshot(_)), _) if feed_reader => {
                revocation_snapshot(&state)
            }
            (Ok(Message::WatchRevocations(w)), _) if feed_reader => {
                // review MED-1: the session becomes the watch stream in the watch pool and gives its request slot
                // back; with the watch pool full it is refused and stays a request session
                match Arc::clone(&state.watches).try_acquire_owned() {
                    Ok(watch) => {
                        drop(permit);
                        let r = watch_revocations(
                            &state,
                            &mut tls,
                            header.request_id,
                            w.from_generation,
                        )
                        .await;
                        drop(watch);
                        return r;
                    }
                    Err(_) => refusal(IdCode::VerifierOverloaded),
                }
            }
            (
                Ok(
                    Message::OpenChallenge(_)
                    | Message::SubmitEvidence(_)
                    | Message::ServiceAdmission(_)
                    | Message::GetRevocationSnapshot(_)
                    | Message::WatchRevocations(_),
                ),
                _,
            ) => refusal(IdCode::RoleMismatch),
            (Ok(_) | Err(_), _) => {
                return refuse_and_close(&mut tls, header.request_id, "frame body").await;
            }
        };
        write_frame(&mut tls, header.request_id, &reply).await?;
    }
}

async fn write_frame(
    w: &mut (impl AsyncWrite + Unpin),
    request_id: u64,
    msg: &Message,
) -> Result<(), &'static str> {
    let f = encode_frame(request_id, msg).map_err(|_| "encode")?;
    // review MED-1: a peer that stops reading cannot hold a session (and its slot) past the write deadline
    tokio::time::timeout(WRITE_TIMEOUT, async {
        w.write_all(&f).await.map_err(|_| "write")?;
        w.flush().await.map_err(|_| "write")
    })
    .await
    .map_err(|_| "write timeout")?
}

async fn refuse_and_close<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    request_id: u64,
    why: &'static str,
) -> Result<(), &'static str> {
    let _ = write_frame(s, request_id, &refusal(IdCode::EvidenceMalformed)).await;
    let _ = s.shutdown().await;
    Err(why)
}

/// Sign `f` with this member's key into a 0x08 message.
fn feed_message(state: &State, f: &nv_stx_identity::revocation::RevocationFeed) -> Message {
    match state.signer.sign_feed(f) {
        Ok(feed) => Message::RevocationFeed(RevocationFeedMessage { feed }),
        Err(e) => {
            tracing::warn!(reason = %e, "revocation feed not signed");
            refusal(IdCode::VerifierOverloaded)
        }
    }
}

/// `GetRevocationSnapshot` (SEAM-13 §3.16, §3.17): the full feed, `base_generation` 0.
fn revocation_snapshot(state: &State) -> Message {
    let snapshot = match state.feed.lock() {
        Ok(f) => f.snapshot(now_ms()),
        Err(_) => return refusal(IdCode::VerifierOverloaded),
    };
    feed_message(state, &snapshot)
}

/// `WatchRevocations` (SEAM-13 §3.17): what the consumer holding `from` needs (a delta, or a snapshot when `from` is
/// 0, ahead or no longer retained), then a delta after each append and a heartbeat every interval, each a 0x08
/// frame under `request_id`, until a write fails.
async fn watch_revocations<S: AsyncWrite + Unpin>(
    state: &State,
    w: &mut S,
    request_id: u64,
    from: u64,
) -> Result<(), &'static str> {
    let mut held = from;
    loop {
        // registered before the feed is read, so an append between the read and the wait is not missed
        let changed = state.feed_changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let next = match state.feed.lock() {
            Ok(f) => f.since(held, now_ms()),
            Err(_) => return Err("feed lock"),
        };
        held = next.generation;
        write_frame(w, request_id, &feed_message(state, &next)).await?;
        // an append wakes it at once; otherwise the interval elapses and the next message is the heartbeat
        let _ = tokio::time::timeout(state.heartbeat, &mut changed).await;
    }
}

fn refusal(code: IdCode) -> Message {
    Message::refusal(code.as_str())
}

fn to_wire(c: &Challenge<VerifierTypes>) -> ChallengeWire {
    ChallengeWire {
        challenge_id: c.id,
        nonce: c.nonce,
        node_id: c.node,
        purpose: c.purpose,
        format: c.format,
        request: c.request.clone(),
        issued_at_ms: c.issued_at_ms,
        expires_at_ms: c.expires_at_ms,
        verifier: c.verifier,
        policy_generation: c.policy_generation,
        extensions: Vec::new(),
    }
}

fn open_challenge(
    state: &State,
    caller: &Caller,
    pin: &MgmtPin,
    r: &OpenChallengeRequest,
) -> Message {
    // SEAM-13 INV-ID-44: a challenge only for the caller's own NodeId, and (§3.5) only while its MK is still associated.
    if r.node_id.as_slice() != caller.node.as_slice() || mk_session_epoch(state, pin).is_none() {
        return refusal(IdCode::DeviceAssociationMismatch);
    }
    let Some(purpose) = ChallengePurpose::from_code(r.purpose) else {
        return refusal(IdCode::EvidenceMalformed);
    };
    if !r
        .formats_supported
        .contains(&EvidenceFormat::DevelopmentNone.code())
    {
        return refusal(IdCode::UnsupportedEvidenceFormat);
    }
    // CT-ID-37: without an admitted time source no challenge (a validity window) is issued.
    let Some(now) = state.time.now_ms() else {
        return refusal(IdCode::TimeUntrusted);
    };
    {
        let Ok(mut opened) = state.opened.lock() else {
            return refusal(IdCode::VerifierOverloaded);
        };
        let q = opened.entry(caller.node).or_default();
        while q
            .front()
            .is_some_and(|t| now.saturating_sub(*t) >= CHALLENGE_WINDOW_MS)
        {
            q.pop_front();
        }
        // OpenChallenge is rate-limited per node (SEAM-13 §3.17).
        if q.len() >= CHALLENGE_BURST {
            return refusal(IdCode::VerifierOverloaded);
        }
        q.push_back(now);
    }
    let Ok(id) = random16(&state.rng) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let req = ChallengeRequest {
        id,
        node: caller.node,
        purpose,
        format: EvidenceFormat::DevelopmentNone,
        request: EvidenceRequest::None,
        verifier: state.member_id,
        policy_generation: 1,
    };
    let issued = match state.store.lock() {
        Ok(mut s) => s.issue(req, &ProviderRegistry::new(), now),
        Err(_) => return refusal(IdCode::VerifierOverloaded),
    };
    match issued {
        Ok(c) => match encode_challenge(&to_wire(&c)) {
            Ok(challenge) => Message::Challenge(OpenChallengeResponse { challenge }),
            Err(_) => refusal(IdCode::VerifierOverloaded),
        },
        Err(e) => refusal(e.code().unwrap_or(IdCode::VerifierOverloaded)),
    }
}

async fn submit_evidence(
    state: Arc<State>,
    caller: &Caller,
    mk_point: Vec<u8>,
    pin: &MgmtPin,
    r: SubmitEvidenceRequest,
) -> Message {
    let wire = BundleWire::from(r);
    // The manifest only (≤ 8 KiB, bounded decode) to find the challenge; the vendor evidence is parsed only by the
    // worker (INV-ID-32).
    let opened = match open_bundle(&wire) {
        Ok(o) => o,
        Err(e) => return refusal(e.code()),
    };
    let m = opened.manifest;
    // SEAM-13 INV-ID-44: evidence only for the caller's own NodeId.
    if m.node_id != caller.node {
        return refusal(IdCode::DeviceAssociationMismatch);
    }
    // (SEAM-13 §3.5) the epoch of the session's own MK: none once an approved rotation replaced it
    let Some(key_epoch) = mk_session_epoch(&state, pin) else {
        return refusal(IdCode::DeviceAssociationMismatch);
    };
    // CT-ID-37: without an admitted time source no decision is issued, and the challenge is not consumed.
    let Some(now) = state.time.now_ms() else {
        return refusal(IdCode::TimeUntrusted);
    };
    // SEAM-13 INV-ID-06: the challenge is consumed here, whatever the worker answers.
    let taken = match state.store.lock() {
        Ok(mut s) => s.take(&m.challenge_id, &caller.node, now),
        Err(_) => return refusal(IdCode::VerifierOverloaded),
    };
    let challenge = match taken {
        Ok(c) => c,
        Err(code) => return refusal(code),
    };
    let Ok(challenge_bytes) = encode_challenge(&to_wire(&challenge)) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let req = WorkerRequest {
        development: true,
        hardware_class: DEV_CLASS.to_owned(),
        now_ms: now,
        challenge: challenge_bytes,
        node_id: caller.node.to_vec(),
        mk_public_key: mk_point,
        key_epoch,
        manifest: wire.manifest,
        forwarder_sig: wire.forwarder_sig,
        vendor_evidence: wire.vendor_evidence,
        vendor_cert_chain: wire.vendor_cert_chain,
        op: OP_EVIDENCE,
        ..WorkerRequest::default()
    };
    let exe = state.worker_exe.clone();
    let reply = match tokio::task::spawn_blocking(move || call_worker(&exe, &req)).await {
        Ok(Ok(r)) => r,
        _ => {
            tracing::warn!("verifier worker failed");
            return refusal(IdCode::VerifierOverloaded);
        }
    };
    if !reply.code.is_empty() {
        return Message::refusal(&reply.code);
    }
    let Ok(evidence_digest) = <[u8; 32]>::try_from(reply.evidence_digest.as_slice()) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let Ok(node) = NodeId::from_bytes(caller.node) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let Ok(cluster) = dev_cluster(&node) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    // S4.17: the node's one device lineage (§3.10 key 3), the one the MK feed gate checks
    let admission_id = device_lineage(&state.trust_domain, &caller.node, key_epoch);
    // every generation is drawn from the feed's clock: above every earlier one, across restarts too (feed.rs). A node
    // or lineage the feed revokes gets no new decision in that lineage (§3.10 key 3: a new lineage starts after
    // revocation, here only through a new MK key epoch).
    let generation = match state.feed.lock() {
        Ok(f) if f.revokes_node(&caller.node, key_epoch, &admission_id) => {
            return refusal(IdCode::AdmissionRevoked);
        }
        Ok(mut f) => f.draw(now),
        Err(_) => return refusal(IdCode::VerifierOverloaded),
    };
    let d = AdmissionDecision {
        common: DecisionCommon {
            admission_id,
            generation,
            trust_domain: state.trust_domain.clone(),
            cluster_id: *cluster.as_bytes(),
            node_id: caller.node,
            key_epoch,
            hardware_class: DEV_CLASS.to_owned(),
            evidence_digest,
            challenge_id: challenge.id,
            // DevelopmentNone: no hardware claims (INV-ID-45).
            claims: Vec::new(),
            policy: ([0; 16], 1),
            reference_set: ([0; 16], 1),
            collateral_generation: 0,
            verifier: (
                state.member_id,
                format!("nv-stx-verifier {}", env!("CARGO_PKG_VERSION")),
            ),
            issued_at_ms: now,
            not_after_ms: now.saturating_add(state.device_ttl_ms),
            audience: vec![DEVICE_AUDIENCE.to_owned()],
            mode: DecisionMode::Development,
            extensions: Vec::new(),
            separation: Separation::Dpu,
            trust_root: None,
        },
        service: None,
    };
    // SEAM-13 INV-ID-41: the signer re-checks (also INV-ID-02): never the member's own node, never a requester that is this
    // member or the subject's verifier, and only a verdict from its own worker (the only verdict source here).
    match state
        .signer
        .sign_device(&d, &(caller.node, Role::Agent), &(state.host, Role::Worker))
    {
        Ok(decision) => Message::Decision(SubmitEvidenceResponse { decision }),
        Err(e) => refusal(e.code()),
    }
}

fn never_revoked(_: &[u8; 16], _: u64) -> bool {
    // No revocation feed in slice 2 (WP-D3-17 task 2): a decision this process signed is current until not_after.
    false
}

/// SEAM-13 §3.12 "device decision current": `bytes` is a device decision this member signed (its key, its trust
/// domain and the node's cluster, audience `svc-issuer`), for `node`, unexpired at `now_ms`. Empty bytes are
/// `ID_ADMISSION_MISSING`.
fn current_device_decision(
    trust_domain: &str,
    member_id: [u8; 16],
    member_public: &[u8],
    bytes: &[u8],
    node: &[u8; 16],
    now_ms: u64,
) -> Result<AdmissionDecision, IdCode> {
    if bytes.is_empty() {
        return Err(IdCode::AdmissionMissing);
    }
    let node_id = NodeId::from_bytes(*node).map_err(|_| IdCode::DeviceAssociationMismatch)?;
    let cluster = dev_cluster(&node_id).map_err(|_| IdCode::DeviceAssociationMismatch)?;
    let members = [MemberKey {
        member_id,
        public_key: member_public,
    }];
    let ctx = VerifyContext {
        trust_domain,
        cluster_id: *cluster.as_bytes(),
        audience: DEVICE_AUDIENCE,
        expected_kind: DecisionKind::Device,
        now_ms,
        member_keys: &members,
        require_production: false,
        is_revoked: &never_revoked,
        presented_spki_sha256: None,
    };
    let v = verify_decision(bytes, &ctx).map_err(|e| e.code())?;
    // SEAM-13 INV-ID-44: the decision is the calling agent's own card's
    if v.decision.common.node_id != *node {
        return Err(IdCode::DeviceAssociationMismatch);
    }
    Ok(v.decision)
}

/// `RequestServiceAdmission` (SEAM-13 §3.12; WP-D3-17 slice 2, development trust domain): the calling agent's node
/// only, a current device decision of this member, a role the development policy admits, the service key's proof of
/// possession checked by the keyless worker and again by the issuer, the leaf issued by the development root
/// (INV-ID-41), and the decision signed only through `AdmissionSigner::sign_service` (INV-ID-02).
async fn request_service_admission(
    state: Arc<State>,
    caller: &Caller,
    r: ServiceAdmissionRequest,
) -> Message {
    let now = now_ms();
    let device = match current_device_decision(
        &state.trust_domain,
        state.member_id,
        &state.member_public,
        &r.device_decision,
        &caller.node,
        now,
    ) {
        Ok(d) => d,
        Err(code) => return refusal(code),
    };
    // The development root's leaf carries no qualifier (OD-ID-17 Q4): a qualified service waits for the svc issuer.
    if !r.qualifier.is_empty() {
        return refusal(IdCode::RoleMismatch);
    }
    let req = WorkerRequest {
        op: OP_SERVICE_POP,
        development: true,
        trust_domain: state.trust_domain.clone(),
        node_id: caller.node.to_vec(),
        role: r.role,
        device_admission_id: device.common.admission_id.to_vec(),
        config_generation: r.config_generation,
        service_key: r.service_key.clone(),
        service_pop: r.pop.clone(),
        ..WorkerRequest::default()
    };
    let exe = state.worker_exe.clone();
    let reply = match tokio::task::spawn_blocking(move || call_worker(&exe, &req)).await {
        Ok(Ok(r)) => r,
        _ => {
            tracing::warn!("verifier worker failed");
            return refusal(IdCode::VerifierOverloaded);
        }
    };
    if !reply.code.is_empty() {
        return Message::refusal(&reply.code);
    }
    // The signer re-checks what it relies on before issuing anything: the role (the worker's verdict is not the only
    // gate) and the subject (INV-ID-41; the guard repeats it at signing).
    let role = match u16::try_from(r.role).ok().map(ServiceRole::from_code) {
        Some(Ok(role)) if DEV_SERVICE_ROLES.contains(&role) => role,
        _ => return refusal(IdCode::RoleMismatch),
    };
    if caller.node == state.host {
        return refusal(IdCode::SelfApprovalForbidden);
    }
    // review MED-4: a retry of the request that made the current decision gets that decision again, with no new leaf
    // and no new entry (checked again under the feed lock below, so two racing copies make one decision)
    let slot = (caller.node, role.code());
    let same = |a: &Admitted| {
        a.service_key == r.service_key
            && a.device_admission_id == device.common.admission_id
            && a.config_generation == r.config_generation
            && a.not_after_ms > now
            && now < a.retry_until_ms
    };
    // WP-D3-17 L2a: a node or lineage the feed revokes gets no service decision (checked again under the lock below)
    let Some(key_epoch) = epoch_of(&state, &caller.node) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    match state.feed.lock() {
        Ok(f) => {
            if let Err(code) =
                service_admission_revoked(&f, &caller.node, key_epoch, &device.common.admission_id)
            {
                return refusal(code);
            }
        }
        Err(_) => return refusal(IdCode::VerifierOverloaded),
    }
    if let Some(reply) = state.feed.lock().ok().and_then(|_feed| {
        let admitted = state.admitted.lock().ok()?;
        admitted
            .get(&slot)
            .filter(|a| same(a))
            .map(|a| a.reply.clone())
    }) {
        return Message::ServiceDecision(reply);
    }
    let (Ok(node), Ok(admission_id)) = (NodeId::from_bytes(caller.node), random16(&state.rng))
    else {
        return refusal(IdCode::VerifierOverloaded);
    };
    // SEAM-13 INV-ID-08: the development root (never this member's signer, INV-ID-41) issues the leaf, after checking
    // the proof itself.
    let leaf = match state.root.issue_admitted(
        &r.service_key,
        &r.pop,
        &node,
        role,
        &device.common.admission_id,
        r.config_generation,
        IssueTime(now / 1000),
    ) {
        Ok(l) => l,
        Err(DevRootError::PopInvalid | DevRootError::KeyFormat | DevRootError::KeyNotOnCurve) => {
            return refusal(IdCode::KeyPossessionFailed);
        }
        Err(DevRootError::RoleNotAllowed(_)) => return refusal(IdCode::RoleMismatch),
        Err(e) => {
            tracing::warn!(reason = %e, "development root refused a service leaf");
            return refusal(IdCode::VerifierOverloaded);
        }
    };
    let Some(spki_sha256) = leaf_spki_sha256(leaf.cert_der.as_ref()) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let not_after = service_not_after(
        now,
        state.service_ttl_ms,
        device.common.not_after_ms,
        leaf.not_after,
    );
    let Ok(entry_id) = random16(&state.rng) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let mut d = AdmissionDecision {
        common: DecisionCommon {
            admission_id,
            // drawn under the feed lock below
            generation: 0,
            trust_domain: state.trust_domain.clone(),
            cluster_id: device.common.cluster_id,
            node_id: caller.node,
            key_epoch,
            hardware_class: DEV_CLASS.to_owned(),
            evidence_digest: device.common.evidence_digest,
            challenge_id: device.common.challenge_id,
            claims: Vec::new(),
            policy: device.common.policy,
            reference_set: device.common.reference_set,
            collateral_generation: 0,
            verifier: (
                state.member_id,
                format!("nv-stx-verifier {}", env!("CARGO_PKG_VERSION")),
            ),
            issued_at_ms: now,
            not_after_ms: not_after,
            audience: vec![SERVICE_AUDIENCE.to_owned(), "kms".to_owned()],
            mode: DecisionMode::Development,
            extensions: Vec::new(),
            separation: Separation::Dpu,
            trust_root: None,
        },
        service: Some(ServiceTerms {
            device_decision: (device.common.admission_id, device.common.generation),
            role: u64::from(role.code()),
            qualifier: None,
            service_key_spki_sha256: spki_sha256,
            cert_serial: leaf.serial.clone(),
            software: Vec::new(),
            scope: ServiceScope {
                pools: Vec::new(),
                namespaces: NamespaceScope::Explicit(Vec::new()),
                scope_generation: 1,
            },
            config_generation: r.config_generation,
            development_epoch: 1,
            // S5.6-3a slice 1c: key 39 comes only from the authoritative Instance record (MD 0x20) for (node, role),
            // never from the requester. The verifier has no metadata read path (and must not need TiKV/PD for its
            // own session), so it omits the key, and nv-stx-lb refuses a TCP storage.rpc peer without it.
            instance_id: None,
        }),
    };
    // §3.16 (SEAM-13 task 2, XO check 1): the new decision and the entry revoking every earlier `(node, role)` lineage
    // are one step under the feed lock. The generation is drawn, the entry's room checked, the decision signed, then
    // the entry appended; the decision bytes leave only after. A refusal in between leaves neither. WP-D3-17 L2a: the
    // entry is appended only when the request replaces the remembered decision's key ([`supersedes`]); a renewal of the
    // same key appends none, and the previous decision runs out at its own not_after.
    let reply = {
        let Ok(mut feed) = state.feed.lock() else {
            return refusal(IdCode::VerifierOverloaded);
        };
        let Ok(mut admitted) = state.admitted.lock() else {
            return refusal(IdCode::VerifierOverloaded);
        };
        // review MED-4: a racing copy of this request already made the decision
        if let Some(a) = admitted.get(&slot).filter(|a| same(a)) {
            return Message::ServiceDecision(a.reply.clone());
        }
        // a revocation appended since the check above (one lock with the decision)
        if let Err(code) =
            service_admission_revoked(&feed, &caller.node, key_epoch, &device.common.admission_id)
        {
            return refusal(code);
        }
        let generation = feed.draw(now);
        d.common.generation = generation;
        let subject = Subject::Service {
            node_id: caller.node,
            role: u64::from(role.code()),
            qualifier: None,
            below_generation: generation,
        };
        let supersede = supersedes(admitted.get(&slot), &r.service_key);
        if supersede && !feed.has_room(&subject) {
            return refusal(IdCode::VerifierOverloaded);
        }
        // SEAM-13 INV-ID-02: requested by the card's agent, verdict from this member's worker; the guard refuses the
        // member's own node and any other verdict origin.
        let decision = match state.signer.sign_service(
            &d,
            &(caller.node, Role::Agent),
            &(state.host, Role::Worker),
        ) {
            Ok(b) => b,
            Err(e) => return refusal(e.code()),
        };
        // (S5.4) the superseding entry is on disk before the new decision leaves; a journal refusal releases neither
        if supersede
            && feed
                .append(RevocationEntry {
                    id: entry_id,
                    subject,
                    reason: REASON_SUPERSEDED,
                    effective_generation: generation,
                    effective_from_ms: now,
                    issued_by: state.member_id,
                })
                .is_err()
        {
            return refusal(IdCode::VerifierOverloaded);
        }
        let reply = ServiceAdmissionResponse {
            decision,
            chain: vec![leaf.cert_der.to_vec()],
        };
        // bounded (MAX_ADMITTED): a new (node, role) past the bound forgets the oldest decision remembered
        if admitted.len() >= MAX_ADMITTED
            && !admitted.contains_key(&slot)
            && let Some(oldest) = admitted
                .iter()
                .min_by_key(|(_, a)| a.generation)
                .map(|(k, _)| *k)
        {
            admitted.remove(&oldest);
        }
        admitted.insert(
            slot,
            Admitted {
                service_key: r.service_key.clone(),
                device_admission_id: device.common.admission_id,
                config_generation: r.config_generation,
                generation,
                not_after_ms: not_after,
                retry_until_ms: retry_until(now, not_after),
                reply: reply.clone(),
            },
        );
        reply
    };
    state.feed_changed.notify_waiters();
    Message::ServiceDecision(reply)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use nv_stx_identity::verifier_rpc::{GetRevocationSnapshotRequest, WatchRevocationsRequest};

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    const TD: &str = "dev-0123456789abcdef";

    /// A device decision for `node` signed by a member hosted on `host`, valid until `not_after`.
    fn device_decision(
        node: [u8; 16],
        host: [u8; 16],
        not_after: u64,
    ) -> ([u8; 16], Vec<u8>, Vec<u8>) {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let public = key.public_key().as_ref().to_vec();
        let member = [0x4D; 16];
        let signer = AdmissionSigner::<VerifierTypes>::new(
            SelfApprovalGuard::new(host, (host, Role::Signer), (host, Role::Worker)),
            member,
            key,
        );
        let cluster = dev_cluster(&NodeId::from_bytes(node).unwrap()).unwrap();
        let d = AdmissionDecision {
            common: DecisionCommon {
                admission_id: [0xA1; 16],
                generation: 1,
                trust_domain: TD.to_owned(),
                cluster_id: *cluster.as_bytes(),
                node_id: node,
                key_epoch: 1,
                hardware_class: DEV_CLASS.to_owned(),
                evidence_digest: [5; 32],
                challenge_id: [6; 16],
                claims: Vec::new(),
                policy: ([0; 16], 1),
                reference_set: ([0; 16], 1),
                collateral_generation: 0,
                verifier: (member, "test".to_owned()),
                issued_at_ms: 1_000,
                not_after_ms: not_after,
                audience: vec![DEVICE_AUDIENCE.to_owned()],
                mode: DecisionMode::Development,
                extensions: Vec::new(),
                separation: Separation::Dpu,
                trust_root: None,
            },
            service: None,
        };
        let bytes = signer
            .sign_device(&d, &(node, Role::Agent), &(host, Role::Worker))
            .unwrap();
        (member, public, bytes)
    }

    /// Slice 2, the "device decision current" rule of `RequestServiceAdmission` (SEAM-13 §3.12). ALLOW: this member's
    /// decision for the caller's node before its not_after. DENY: empty (`ID_ADMISSION_MISSING`), at or past not_after
    /// (`ID_ADMISSION_EXPIRED`), another node's decision, and a decision under another member's key.
    #[test]
    fn a_service_admission_needs_a_current_device_decision_of_this_member() {
        let (node, other, host) = ([0x21; 16], [0x31; 16], [0x11; 16]);
        let (member, public, bytes) = device_decision(node, host, 5_000);
        let check = |b: &[u8], n: &[u8; 16], now: u64| {
            current_device_decision(TD, member, &public, b, n, now)
        };
        assert_eq!(check(&bytes, &node, 4_999).unwrap().common.node_id, node);
        assert_eq!(
            check(&[], &node, 4_999).err(),
            Some(IdCode::AdmissionMissing)
        );
        assert_eq!(
            check(&bytes, &node, 5_000).err(),
            Some(IdCode::AdmissionExpired)
        );
        assert!(
            check(&bytes, &other, 4_999).is_err(),
            "another node's decision"
        );
        let (_, stranger_key, _) = device_decision(node, host, 5_000);
        assert_eq!(
            current_device_decision(TD, member, &stranger_key, &bytes, &node, 4_999).err(),
            Some(IdCode::AdmissionMissing),
            "a key that did not sign it"
        );
    }

    /// S4.17 (XO ruling, 13 November 2026), the gate an `MK` session's feed read passes (`mk_associated`): the shared
    /// association plus this member's feed, no per-member admission record. ALLOW: an associated node no entry
    /// revokes, with no device decision at all. DENY: a node not in the association; an associated node revoked by a
    /// `Node` entry (no epoch bound, and a bound above its key epoch); one revoked by a `DeviceDecision` entry naming
    /// its device lineage. PRESERVE: another node's entry, a `Node` entry bounded at or below its epoch, and a lineage
    /// entry for another key epoch revoke nothing here. No verifier route revokes a node or a device lineage yet, so
    /// the revoked cases are tested here, on the feed log the route reads (the session-level non-associated DENY and the
    /// ALLOW are in `tests/verifier_serve_e2e.rs`). The allowlist is exactly the two feed reads.
    #[test]
    fn s4_17_an_mk_reads_the_feed_only_for_an_associated_unrevoked_node() {
        let (node, stranger) = ([0x21; 16], [0x31; 16]);
        let epochs: HashMap<[u8; 16], u64> = [(node, 2)].into_iter().collect();
        let lineage = device_lineage(TD, &node, 2);
        // the lineage is one per (domain, node, epoch): stable, and new for another epoch, node or domain
        assert_eq!(lineage, device_lineage(TD, &node, 2));
        assert_ne!(lineage, device_lineage(TD, &node, 3));
        assert_ne!(lineage, device_lineage(TD, &stranger, 2));
        assert_ne!(lineage, device_lineage("dev-other", &node, 2));
        let entry = |subject: Subject, g: u64| RevocationEntry {
            id: [0x99; 16],
            subject,
            reason: REASON_SUPERSEDED,
            effective_generation: g,
            effective_from_ms: 2_000,
            issued_by: [0x44; 16],
        };
        let with = |subject: Subject| {
            let mut f = FeedLog::new(TD, [0xC1; 16], 1_000);
            let g = f.draw(2_000);
            f.append(entry(subject, g)).unwrap();
            f
        };
        let empty = FeedLog::new(TD, [0xC1; 16], 1_000);
        assert!(mk_associated(TD, &epochs, &empty, &node), "ALLOW");
        assert!(
            !mk_associated(TD, &epochs, &empty, &stranger),
            "not associated"
        );
        for (subject, why) in [
            (
                Subject::Node {
                    node_id: node,
                    below_key_epoch: None,
                },
                "revoked by node",
            ),
            (
                Subject::Node {
                    node_id: node,
                    below_key_epoch: Some(3),
                },
                "revoked by node below a higher epoch",
            ),
            (
                Subject::DeviceDecision {
                    admission_id: lineage,
                    below_generation: 1,
                },
                "revoked by lineage",
            ),
        ] {
            assert!(!mk_associated(TD, &epochs, &with(subject), &node), "{why}");
        }
        for (subject, why) in [
            (
                Subject::Node {
                    node_id: stranger,
                    below_key_epoch: None,
                },
                "another node's entry",
            ),
            (
                Subject::Node {
                    node_id: node,
                    below_key_epoch: Some(2),
                },
                "a node entry at the current epoch",
            ),
            (
                Subject::DeviceDecision {
                    admission_id: device_lineage(TD, &node, 1),
                    below_generation: u64::MAX,
                },
                "an earlier epoch's lineage",
            ),
        ] {
            assert!(mk_associated(TD, &epochs, &with(subject), &node), "{why}");
        }
        let snap = Message::GetRevocationSnapshot(GetRevocationSnapshotRequest {});
        let watch = Message::WatchRevocations(WatchRevocationsRequest { from_generation: 0 });
        assert!(mk_feed_method(&snap) && mk_feed_method(&watch));
        let other = Message::OpenChallenge(OpenChallengeRequest {
            node_id: node.to_vec(),
            purpose: 1,
            formats_supported: Vec::new(),
        });
        assert!(!mk_feed_method(&other));
    }

    /// S4.17 `--member-key`: ALLOW: an absent file is created 0600 and a restart reads the same key (so the same
    /// member ID). DENY: a key file readable by group or others, and a symlink, are refused.
    #[test]
    fn s4_17_member_key_survives_a_restart_and_refuses_an_exposed_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("nvstx-member-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (rng, p) = (SystemRandom::new(), dir.join("member.key"));
        let first = load_member_key(&p, &rng).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let again = load_member_key(&p, &rng).unwrap();
        assert_eq!(first.public_key().as_ref(), again.public_key().as_ref());
        assert_eq!(
            member_id_of(first.public_key().as_ref()),
            member_id_of(again.public_key().as_ref())
        );
        let link = dir.join("link.key");
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(load_member_key(&link, &rng).is_err(), "a symlink");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(load_member_key(&p, &rng).is_err(), "group-readable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn args_refuse_a_wildcard_and_default_the_port() {
        let node = NodeId::from_bytes([1; 16]).unwrap().to_text();
        let base = |l: &str| {
            s(&[
                "--dir",
                "/d",
                "--node",
                &node,
                "--listen",
                l,
                "--associations",
                "/a",
            ])
        };
        assert_eq!(parse_args(&base("127.0.0.1")).unwrap().listen.port(), 7470);
        assert_eq!(parse_args(&base("127.0.0.1:0")).unwrap().listen.port(), 0);
        assert!(parse_args(&base("0.0.0.0:7470")).is_err());
        assert!(parse_args(&base("[::]:7470")).is_err());
        assert!(parse_args(&s(&["--dir", "/d"])).is_err());
    }

    /// S5.4 slice 2: `--journal-raft DIR` is taken alone (ALLOW) and refused together with `--journal` (DENY: one
    /// journal per member).
    #[test]
    fn s54_args_take_one_journal() {
        let node = NodeId::from_bytes([1; 16]).unwrap().to_text();
        let with = |extra: &[&str]| {
            let mut a = s(&[
                "--dir",
                "/d",
                "--node",
                &node,
                "--listen",
                "127.0.0.1",
                "--associations",
                "/a",
            ]);
            a.extend(s(extra));
            parse_args(&a)
        };
        let raft = with(&["--journal-raft", "/j"]).unwrap();
        assert_eq!(
            (raft.journal_raft.as_deref(), raft.journal.as_deref()),
            (Some(Path::new("/j")), None)
        );
        assert!(with(&["--journal", "/f"]).unwrap().journal_raft.is_none());
        assert!(
            with(&["--journal", "/f", "--journal-raft", "/j"])
                .unwrap_err()
                .contains("mutually exclusive")
        );
    }

    /// WP-D3-17 L1, L2a (operator ruling q122): `--device-ttl-ms` and `--service-ttl-ms` default to 72 h and take only
    /// 1000..=259200000 (the `decision::ttl` set).
    #[test]
    fn args_bound_the_device_ttl() {
        let node = NodeId::from_bytes([1; 16]).unwrap().to_text();
        for (flag, default) in [
            ("--device-ttl-ms", ttl::DEVICE_TTL_DEFAULT_MS),
            ("--service-ttl-ms", ttl::SERVICE_TTL_DEFAULT_MS),
        ] {
            let with = |v: Option<&str>| {
                let mut a = vec![
                    "--dir",
                    "/d",
                    "--node",
                    node.as_str(),
                    "--listen",
                    "127.0.0.1:0",
                    "--associations",
                    "/a",
                ];
                if let Some(t) = v {
                    a.extend([flag, t]);
                }
                parse_args(&s(&a)).map(|a| {
                    if flag == "--device-ttl-ms" {
                        a.device_ttl_ms
                    } else {
                        a.service_ttl_ms
                    }
                })
            };
            assert_eq!(with(None), Ok(default), "{flag}");
            assert_eq!(default, 259_200_000, "{flag}: 72 h");
            assert_eq!(with(Some("1000")), Ok(1_000), "{flag}");
            assert_eq!(with(Some("259200000")), Ok(259_200_000), "{flag}");
            for bad in ["999", "259200001", "0", "x"] {
                assert!(with(Some(bad)).is_err(), "{flag} {bad}");
            }
        }
    }

    /// WP-D3-17 L2a, the service decision's lifetime (SEAM-13 INV-ID-09) and the idempotent retry window (review
    /// MED-4). ALLOW: `now` + the TTL when the device decision and the leaf outlive it. DENY: never past the device
    /// decision or the leaf. The retry window is the first half of the lifetime, so a renewal at 2/3 is a new request.
    #[test]
    fn l2a_a_service_decision_lives_its_ttl_never_past_its_device_decision_or_leaf() {
        let now = 1_000_000;
        assert_eq!(
            service_not_after(now, 60_000, u64::MAX, u64::MAX / 1000),
            now + 60_000
        );
        assert_eq!(
            service_not_after(now, 60_000, now + 5, u64::MAX / 1000),
            now + 5,
            "device"
        );
        assert_eq!(
            service_not_after(now, 60_000, u64::MAX, (now + 9_000) / 1000),
            now + 9_000,
            "leaf"
        );
        let until = retry_until(now, now + 60_000);
        assert_eq!(until, now + 30_000);
        assert!(
            until < now + 40_000,
            "a 2/3 renewal is past the retry window"
        );
        assert_eq!(
            retry_until(now, now),
            now,
            "an empty lifetime retries nothing"
        );
    }

    /// WP-D3-17 L2a: `RequestServiceAdmission`'s revocation gate, on the feed log the route reads, revoked through the
    /// test-only hook `feed::test_revoke_node` (no verifier route revokes yet). ALLOW: an unrevoked node and lineage.
    /// DENY (`ID_ADMISSION_REVOKED`): the node revoked at its key epoch; its device lineage revoked. PRESERVE: a node
    /// revocation bounded at or below its epoch, and another node's entry, revoke nothing.
    #[test]
    fn l2a_a_service_admission_is_refused_for_a_revoked_node_or_lineage() {
        let (node, other) = ([0x21; 16], [0x31; 16]);
        let lineage = device_lineage(TD, &node, 2);
        let fresh = || FeedLog::new(TD, [0xC1; 16], 1_000);
        assert_eq!(
            service_admission_revoked(&fresh(), &node, 2, &lineage),
            Ok(()),
            "ALLOW"
        );
        let mut f = fresh();
        crate::feed::test_revoke_node(&mut f, &node, None, 2_000);
        assert_eq!(
            service_admission_revoked(&f, &node, 2, &lineage),
            Err(IdCode::AdmissionRevoked),
            "node"
        );
        let mut f = fresh();
        crate::feed::test_revoke_lineage(&mut f, &lineage, 2_000);
        assert_eq!(
            service_admission_revoked(&f, &node, 2, &lineage),
            Err(IdCode::AdmissionRevoked),
            "lineage"
        );
        let mut f = fresh();
        crate::feed::test_revoke_node(&mut f, &node, Some(2), 2_000);
        assert_eq!(
            service_admission_revoked(&f, &node, 2, &lineage),
            Ok(()),
            "bounded at the epoch"
        );
        let mut f = fresh();
        crate::feed::test_revoke_node(&mut f, &other, None, 2_000);
        assert_eq!(
            service_admission_revoked(&f, &node, 2, &lineage),
            Ok(()),
            "another node"
        );
    }

    /// S5.5 slice 2, the administrator's approval of a rotated `MK` (SEAM-13 §3.5). ALLOW: the node's new fingerprint
    /// at key epoch + 1 is accepted after a `Node` entry revokes every decision below the new epoch (the old epoch's
    /// lineage is revoked, the new one is not); an unchanged file appends nothing. DENY, nothing changed: a key epoch
    /// that falls, and a fingerprint that changes without a new epoch.
    #[test]
    fn an_approved_rotation_revokes_the_old_epoch_and_a_bad_reload_changes_nothing() {
        let node = NodeId::from_bytes([0x42; 16]).unwrap();
        let fp1 = NodeFingerprint::from_bytes([1; 32]);
        let fp2 = NodeFingerprint::from_bytes([2; 32]);
        let line = |fp: &NodeFingerprint, e: u64| format!("{node} {} {e}\n", fp.display());
        let pin = |fp| MgmtPin {
            node_id: node,
            fingerprint: fp,
        };
        let mut feed = FeedLog::new(TD, [0xC1; 16], 1_000);
        let mut epochs: HashMap<[u8; 16], u64> = [(*node.as_bytes(), 1)].into();
        let n = *node.as_bytes();
        let ids = || Ok([0x11; 16]);
        let lineage = |e| device_lineage(TD, &n, e);
        // DENY: a fingerprint change at the same epoch, and a falling epoch
        // (file, epoch held now): fp2 at the held epoch 1; fp1 at epoch 1 below the held 2
        for (text, held) in [(line(&fp2, 1), 1u64), (line(&fp1, 1), 2)] {
            let a = parse_associations(&text).unwrap();
            let mut e2: HashMap<[u8; 16], u64> = [(n, held)].into();
            let r = apply_associations(&a, &mut feed, &mut e2, &[pin(fp1)], ids, [9; 16], 2_000);
            assert!(r.is_err(), "{text}: {r:?}");
            assert_eq!(e2.get(&n), Some(&held), "{text}: epochs unchanged");
        }
        assert!(!feed.revokes_node(&n, 1, &lineage(1)), "nothing appended");
        // ALLOW: the rotation
        let a = parse_associations(&line(&fp2, 2)).unwrap();
        let r = apply_associations(&a, &mut feed, &mut epochs, &[pin(fp1)], ids, [9; 16], 2_000);
        assert_eq!(r, Ok(vec![(n, 2)]));
        assert_eq!(epochs.get(&n), Some(&2));
        assert!(
            feed.revokes_node(&n, 1, &lineage(1)),
            "the old epoch is revoked"
        );
        assert!(
            !feed.revokes_node(&n, 2, &lineage(2)),
            "the new epoch is not"
        );
        // ALLOW: an unchanged reload appends nothing
        let g = feed.generation();
        let r = apply_associations(&a, &mut feed, &mut epochs, &[pin(fp2)], ids, [9; 16], 3_000);
        assert_eq!(r, Ok(vec![]));
        assert_eq!(feed.generation(), g);
    }

    /// S5.5 slice 2 (SEAM-13 §3.5, pilot review H1): a session the old `MK` opened before the approved rotation acts
    /// at no epoch. DENY: the old pin after the reload (the node's epoch rose, the pin is gone). ALLOW: the new pin at
    /// the new epoch, and the old pin before the reload.
    #[test]
    fn an_mk_session_acts_only_while_its_pin_is_associated() {
        let node = NodeId::from_bytes([0x42; 16]).unwrap();
        let pin = |b| MgmtPin {
            node_id: node,
            fingerprint: NodeFingerprint::from_bytes([b; 32]),
        };
        let (old, new) = (pin(1), pin(2));
        let n = *node.as_bytes();
        // before the approval: the old pin at epoch 1
        let before: HashMap<[u8; 16], u64> = [(n, 1)].into();
        assert_eq!(session_epoch(&before, &[old], &old), Some(1));
        // after the approval: the new pin at epoch 2; the old session gets nothing
        let after: HashMap<[u8; 16], u64> = [(n, 2)].into();
        assert_eq!(session_epoch(&after, &[new], &new), Some(2));
        assert_eq!(
            session_epoch(&after, &[new], &old),
            None,
            "rotated: refused"
        );
    }
}
