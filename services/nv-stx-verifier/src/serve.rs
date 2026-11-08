//! `nv-stx-verifier serve`: `verifier.api` (SEAM-12 0x0040, port 7470, `tls.service`, ALPN `nvid/1`) for a development
//! trust domain (S4.17, WP-D3-17 slice 1).
//!
//! ```text
//! nv-stx-verifier serve --dir DEV_ROOT_DIR --node NODE_ID --listen IP[:PORT] --associations FILE [--run-file FILE]
//! ```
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
//! * **Keys.** The leaf key and the member's decision-signing key are drawn at start and held only in this process's
//!   memory; the worker never sees either. `--run-file` (written after the bind) publishes the bound address, the
//!   member ID and the member public key a consumer verifies decisions with.
//! * **Time.** The system clock, as the bed does (development trust domain only; SEAM-06 trusted time is owed).
//!
//! Out of slice: the unit, accounts and seccomp (SEAM-19), the verifier journal (OD-ID-03), service admission, the
//! revocation feed and hardware formats.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevRoot, dev_cluster, pop_message};
use nv_stx_identity::decision::signer::AdmissionSigner;
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionMode, SelfApprovalGuard, Separation,
};
use nv_stx_identity::evidence::bundle::{BundleWire, open_bundle};
use nv_stx_identity::evidence::wire::{ChallengeWire, encode_challenge};
use nv_stx_identity::evidence::{
    Challenge, ChallengePurpose, ChallengeRequest, ChallengeStore, ChallengeTtl, EvidenceFormat,
    EvidenceRequest, IdCode, MemChallengeStore, ProviderRegistry,
};
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_identity::node::NodeFingerprint;
use nv_stx_identity::peer_binding::leaf_spki;
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_identity::tls::verifier_api::{MkPinnedClientVerifier, verifier_api_server_config};
use nv_stx_identity::verifier_rpc::{
    FrameHeader, HEADER_LEN, Message, OpenChallengeRequest, OpenChallengeResponse,
    SubmitEvidenceRequest, SubmitEvidenceResponse, decode_body, encode_frame,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

use crate::types::{DEV_CLASS, Role, VerifierTypes};
use crate::worker::{WorkerRequest, call_worker};

/// SEAM-12 0x0040 `verifier.api`'s port.
pub(crate) const VERIFIER_API_PORT: u16 = 7470;
/// Connections served at once; beyond it a new connection waits for a slot.
const MAX_CONNECTIONS: usize = 32;
/// The TLS handshake deadline.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// The deadline for the next frame of an idle connection.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// SEAM-13 §3.25 `identity.verifier.challenge_burst_count` / `challenge_window_s`.
const CHALLENGE_BURST: usize = 6;
const CHALLENGE_WINDOW_MS: u64 = 60_000;
/// SEAM-13 §3.25 `identity.verifier.queue_max_count`: challenges held at once.
const CHALLENGE_CAPACITY: usize = 512;
/// A development device decision's validity.
const DEVICE_DECISION_TTL_MS: u64 = 86_400_000;
/// The device decision's audience: the service-identity issuer (SEAM-13 §3.10 key 19).
pub(crate) const DEVICE_AUDIENCE: &str = "svc-issuer";

/// The parsed command line.
#[derive(Debug)]
pub(crate) struct ServeArgs {
    dir: PathBuf,
    node: NodeId,
    listen: SocketAddr,
    associations: PathBuf,
    run_file: Option<PathBuf>,
    time: TimeSource,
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
            "--time-source",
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
    Ok(ServeArgs {
        dir: PathBuf::from(need("--dir")?),
        node: NodeId::parse_text(need("--node")?).map_err(|_| "--node: not a NodeId".to_owned())?,
        listen,
        associations: PathBuf::from(need("--associations")?),
        run_file: kv.get("--run-file").map(PathBuf::from),
        time: kv
            .get("--time-source")
            .map_or(Ok(TimeSource::Host), |s| TimeSource::parse(s))?,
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
    trust_domain: String,
    callers: Arc<MkPinnedClientVerifier>,
    epochs: HashMap<[u8; 16], u64>,
    store: Mutex<MemChallengeStore<VerifierTypes>>,
    opened: Mutex<HashMap<[u8; 16], VecDeque<u64>>>,
    signer: AdmissionSigner<VerifierTypes>,
    worker_exe: PathBuf,
    rng: SystemRandom,
    time: TimeSource,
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
        "listen={addr}\nmember_id={}\nmember_public_key={}\ntrust_domain={}\n{ready}",
        hex(&s.member_id),
        hex(member_public),
        s.trust_domain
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
    let callers = Arc::new(MkPinnedClientVerifier::new(
        assoc.iter().map(|a| a.pin).collect(),
    ));
    let tls =
        verifier_api_server_config(leaf, Arc::clone(&callers)).map_err(|e| format!("tls: {e}"))?;
    let member_key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
        .map_err(|_| "member key".to_owned())?;
    let member_public = member_key.public_key().as_ref().to_vec();
    let member_id = random16(&rng)?;
    let host = *args.node.as_bytes();
    let ttl = ChallengeTtl::from_secs(ChallengeTtl::DEFAULT_S).ok_or("challenge ttl")?;
    let state = Arc::new(State {
        host,
        member_id,
        trust_domain: root.trust_domain().to_owned(),
        callers,
        epochs: assoc
            .iter()
            .map(|a| (*a.pin.node_id.as_bytes(), a.key_epoch))
            .collect(),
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
            if let Err(e) = connection(acceptor, state, tcp).await {
                tracing::warn!(peer = %peer, reason = e, "verifier.api connection closed");
            }
            drop(permit);
        });
    }
}

/// The caller a handshake authenticated.
struct Caller {
    node: [u8; 16],
    mk_point: Vec<u8>,
}

async fn connection(
    acceptor: TlsAcceptor,
    state: Arc<State>,
    tcp: TcpStream,
) -> Result<(), &'static str> {
    let mut tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(tcp))
        .await
        .map_err(|_| "handshake timeout")?
        .map_err(|_| "handshake failed")?;
    let caller = {
        let (_, conn) = tls.get_ref();
        let certs = conn.peer_certificates().ok_or("no client certificate")?;
        // SEAM-13 INV-ID-44: the connection acts only for its association's NodeId.
        let pin = state.callers.caller(certs).ok_or("not an associated MK")?;
        let spki = certs
            .first()
            .and_then(|c| leaf_spki(c.as_ref()))
            .ok_or("MK key")?;
        let point = spki.get(spki.len().saturating_sub(65)..).ok_or("MK key")?;
        Caller {
            node: *pin.node_id.as_bytes(),
            mk_point: point.to_vec(),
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
        let reply = match decode_body(&header, &body) {
            Ok(Message::OpenChallenge(r)) => open_challenge(&state, &caller, &r),
            Ok(Message::SubmitEvidence(r)) => submit_evidence(Arc::clone(&state), &caller, r).await,
            Ok(_) | Err(_) => {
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
    w.write_all(&f).await.map_err(|_| "write")?;
    w.flush().await.map_err(|_| "write")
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

fn open_challenge(state: &State, caller: &Caller, r: &OpenChallengeRequest) -> Message {
    // SEAM-13 INV-ID-44: a challenge only for the caller's own NodeId.
    if r.node_id.as_slice() != caller.node.as_slice() {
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

async fn submit_evidence(state: Arc<State>, caller: &Caller, r: SubmitEvidenceRequest) -> Message {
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
    let Some(key_epoch) = state.epochs.get(&caller.node).copied() else {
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
        mk_public_key: caller.mk_point.clone(),
        key_epoch,
        manifest: wire.manifest,
        forwarder_sig: wire.forwarder_sig,
        vendor_evidence: wire.vendor_evidence,
        vendor_cert_chain: wire.vendor_cert_chain,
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
    let (Ok(admission_id), Ok(node)) = (random16(&state.rng), NodeId::from_bytes(caller.node))
    else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let Ok(cluster) = dev_cluster(&node) else {
        return refusal(IdCode::VerifierOverloaded);
    };
    let d = AdmissionDecision {
        common: DecisionCommon {
            admission_id,
            generation: 1,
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
            not_after_ms: now.saturating_add(DEVICE_DECISION_TTL_MS),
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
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
}
