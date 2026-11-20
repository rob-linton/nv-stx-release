//! `serve`'s development mode (S4.17, WP-D3-17 slices 1 and 2): `verifier.api` for a development trust domain.
//!
//! **Feature `dev-host-verifier` only (operator ruling q74 (c), 9 November 2026: the development root stays on its
//! card).** This module is the only place the verifier loads a development root ([`DevRoot::load`]), issues a leaf
//! from one ([`DevRoot::issue_admitted`]) or answers an admission request. Run off its card, it needs a copy of that
//! card's root, which q74 (c) forbids, so it is compiled only under that non-default feature, which `xtask dist`
//! refuses; without it a development-only argument makes `serve` exit 78 with `ID_DEVELOPMENT_MODE_FORBIDDEN`
//! (`main.rs`). The listener, the callers, the feed, the member key and the journal are the parent module's, shared with
//! the production mode (S5.4 slice 3).
//!
//! `--device-ttl-ms` and `--service-ttl-ms` (each 1000..=259200000, default 72 h; WP-D3-17 L2a, operator ruling q122:
//! the set is `nv_stx_identity::decision::ttl`) are a device and a service decision's validity: a test run's short
//! decisions make the agent's renewal observable (WP-D3-17 L1, L2a). A service decision is also never valid past its
//! device decision or its leaf (INV-ID-09).
//!
//! * **Identity.** `--dir` is a WP-D0-08 development root ([`DevRoot::load`]). At start the verifier draws a fresh
//!   P-256 key and has the root issue its `svc` leaf of role `verifier` for `--node`, the node it runs on. The root, not
//!   this member's signer, issues it (INV-ID-41). A trust domain that is not `dev-*` is refused at start.
//! * **Calls.** `OpenChallenge` and `SubmitEvidence`, both for the caller's own `NodeId` only (otherwise
//!   `ID_DEVICE_ASSOCIATION_MISMATCH`). A challenge is issued for `DevelopmentNone` only, from an in-memory
//!   single-process store (default TTL 120 s), at most 6 per node per 60 s (`ID_VERIFIER_OVERLOADED` beyond).
//!   `SubmitEvidence` takes the challenge (single use), hands the bundle to a fresh keyless `worker` child, and signs
//!   the device decision only through `AdmissionSigner`, whose guard refuses the verifier's own node and any verdict
//!   that is not this member's worker's. No request field carries a verdict.
//! * **Keys.** The leaf key is drawn at start and held only in this process's memory; the worker never sees it or the
//!   member key. `--run-file` (written after the bind) publishes the bound address, the member ID and the member public
//!   key a consumer verifies decisions with.
//! * **Time.** The system clock, as the bed does (development trust domain only; SEAM-06 trusted time is owed).
//! * **Service admission** (WP-D3-17 slice 2, SEAM-13 §3.12, XO ruling (i)). `RequestServiceAdmission` is served only
//!   on a session authenticated by an associated card's `agent` leaf from this development root (an `MK` session gets
//!   `ID_ROLE_MISMATCH`, as does an agent session on `OpenChallenge` or `SubmitEvidence`). It needs a current device
//!   decision this member signed for the agent's node, a role of `DEV_SERVICE_ROLES`, and the service key's proof of
//!   possession, which the keyless worker checks and the development root checks again before it issues the leaf.
//!   The service decision binds the leaf's key and serial and is signed only through `AdmissionSigner::sign_service`.
//! * **Only the latest device decision admits services** (S5.4 P4, SEAM-13 INV-ID-47; [`super::DeviceFloors`]). Each
//!   node's floor is raised, under the feed lock, to every device decision this member issues for it (whatever the
//!   challenge's purpose) and to every `OpenChallenge` whose purpose declares a platform change (`Boot`, which the
//!   agent sends first after every start, `FirmwareChange`, `Replacement`, `PostUpdate`). A service admission reads it
//!   under the same lock, at the first check and again where the decision is signed: a device decision below it is
//!   `ID_ADMISSION_EXPIRED`, so a service is admitted again only on the node's newest evidence. The floor is in memory:
//!   a verifier restart forgets it (the decision's own `not_after` still bounds it).

use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::cert::IssueTime;
use nv_stx_identity::cert::dev_root::{DevRoot, DevRootError, dev_cluster, pop_message};
use nv_stx_identity::decision::ttl;
use nv_stx_identity::decision::{
    AdmissionDecision, DecisionCommon, DecisionKind, DecisionMode, MemberKey, NamespaceScope,
    Separation, ServiceScope, ServiceTerms, VerifyContext, verify_decision,
};
use nv_stx_identity::evidence::bundle::{BundleWire, open_bundle};
use nv_stx_identity::evidence::wire::{ChallengeWire, encode_challenge};
use nv_stx_identity::evidence::{
    Challenge, ChallengePurpose, ChallengeRequest, ChallengeStore, ChallengeTtl, EvidenceFormat,
    EvidenceRequest, IdCode, MemChallengeStore, ProviderRegistry,
};
use nv_stx_identity::names::is_dev_trust_domain;
use nv_stx_identity::peer_binding::leaf_spki_sha256;
use nv_stx_identity::revocation::{REASON_SUPERSEDED, RevocationEntry, Subject};
use nv_stx_identity::tls::mgmt::MgmtPin;
use nv_stx_identity::tls::verifier_api::MkPinnedClientVerifier;
use nv_stx_identity::verifier_rpc::{
    Message, OpenChallengeRequest, OpenChallengeResponse, ServiceAdmissionRequest,
    ServiceAdmissionResponse, SubmitEvidenceRequest, SubmitEvidenceResponse,
};
use nv_stx_types::ServiceRole;
use nv_stx_types::id::NodeId;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;

use super::{
    Caller, CallerKind, DeviceFloors, Identity, Mode, State, device_lineage, now_ms, random16,
    refusal,
};
use crate::feed::FeedLog;
use crate::types::{DEV_CLASS, DEV_SERVICE_ROLES, Role, VerifierTypes};
use crate::worker::{OP_EVIDENCE, OP_SERVICE_POP, WorkerRequest, call_worker};

/// Service decisions remembered for `RequestServiceAdmission`'s idempotent retry (review MED-4), one per
/// `(node, role)`; beyond it the oldest is forgotten (a retry of a forgotten one is a new admission).
const MAX_ADMITTED: usize = 256;
/// SEAM-13 §3.25 `identity.verifier.challenge_burst_count` / `challenge_window_s`.
const CHALLENGE_BURST: usize = 6;
const CHALLENGE_WINDOW_MS: u64 = 60_000;
/// SEAM-13 §3.25 `identity.verifier.queue_max_count`: challenges held at once.
const CHALLENGE_CAPACITY: usize = 512;
/// The device decision's audience: the service-identity issuer (SEAM-13 §3.10 key 19).
pub(crate) const DEVICE_AUDIENCE: &str = "svc-issuer";
/// A service decision's audience: the service's peers (SEAM-13 §3.10 key 19; §3.15 check 5), and the KMS.
pub(crate) const SERVICE_AUDIENCE: &str = "peers";

/// The development mode's own arguments.
#[derive(Debug)]
pub(crate) struct DevArgs {
    dir: PathBuf,
    time: TimeSource,
    device_ttl_ms: u64,
    service_ttl_ms: u64,
}

/// The development mode's arguments out of the parsed key-value pairs (`--dir` is present).
pub(super) fn parse_args(kv: &HashMap<&str, &str>) -> Result<DevArgs, String> {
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
    Ok(DevArgs {
        dir: kv
            .get("--dir")
            .map(PathBuf::from)
            .ok_or("--dir is required")?,
        time: kv
            .get("--time-source")
            .map_or(Ok(TimeSource::Host), |s| TimeSource::parse(s))?,
        device_ttl_ms,
        service_ttl_ms,
    })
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

/// The development mode's state, beside the shared [`State`].
pub(crate) struct Dev {
    /// The development root: the issuer of the leaves a service admission grants (INV-ID-41: never this member's
    /// signer).
    root: DevRoot,
    store: Mutex<MemChallengeStore<VerifierTypes>>,
    opened: Mutex<HashMap<[u8; 16], VecDeque<u64>>>,
    worker_exe: PathBuf,
    time: TimeSource,
    /// A device decision's validity (`--device-ttl-ms`, default 72 h).
    device_ttl_ms: u64,
    /// A service decision's longest validity (`--service-ttl-ms`, default 72 h).
    service_ttl_ms: u64,
    /// The current service decision per `(node, role)`, for the idempotent retry (review MED-4). Locked only while the
    /// feed lock is held, so a retry and a re-admission are ordered with the feed.
    admitted: Mutex<HashMap<([u8; 16], u16), Admitted>>,
    /// (S5.4 P4, SEAM-13 INV-ID-47) Each node's device-decision floor: its latest device decision or declared platform
    /// change. Locked only while the feed lock is held (written and read), so a service admission and a newer decision
    /// or change are ordered with the feed.
    floors: Mutex<DeviceFloors>,
}

impl Dev {
    /// The run file's readiness lines: `ID_TIME_UNTRUSTED` means readiness false (SEAM-13 §6.1; CT-ID-37 "roles not
    /// ready").
    pub(super) fn ready_lines(&self) -> String {
        match self.time {
            TimeSource::Host => "ready=true\n".to_owned(),
            TimeSource::None => "ready=false\nnot_ready_reason=ID_TIME_UNTRUSTED\n".to_owned(),
        }
    }

    pub(super) fn log_start(&self) {
        if self.time == TimeSource::None {
            tracing::warn!(
                code = IdCode::TimeUntrusted.as_str(),
                "verifier.api not ready: no admitted time source, no challenge or decision is issued"
            );
        }
    }
}

/// The development mode's identity: the root at `--dir` (a development trust domain only), the verifier leaf it
/// issues for `node`, and the callers (the associated `MK`s and, XO ruling (i), the associated cards' `agent`, `lb`,
/// `storage` and `kms` leaves from this root).
pub(super) fn identity(
    d: DevArgs,
    node: &NodeId,
    pins: Vec<MgmtPin>,
    rng: &SystemRandom,
    worker_exe: PathBuf,
) -> Result<Identity, String> {
    let root = DevRoot::load(&d.dir).map_err(|e| format!("dev root: {e}"))?;
    // SEAM-13 INV-ID-45: this verifier serves DevelopmentNone, so only a development trust domain.
    if !is_dev_trust_domain(root.trust_domain()) {
        return Err(format!(
            "{}: not a development trust domain",
            root.trust_domain()
        ));
    }
    let leaf = Arc::new(issue_leaf(&root, node, rng)?);
    // XO ruling (i): the associated cards' `agent` leaves from this development root are callers too, for
    // RequestServiceAdmission only.
    let callers = Arc::new(
        MkPinnedClientVerifier::new(pins)
            .with_agent_root(&root.certificate(), root.trust_domain())
            .map_err(|e| format!("agent root: {e}"))?,
    );
    let feed_cluster = *dev_cluster(node)
        .map_err(|e| format!("feed cluster: {e}"))?
        .as_bytes();
    let ttl = ChallengeTtl::from_secs(ChallengeTtl::DEFAULT_S).ok_or("challenge ttl")?;
    Ok(Identity {
        leaf,
        trust_domain: root.trust_domain().to_owned(),
        feed_cluster,
        callers,
        mode: Mode::Development(Box::new(Dev {
            root,
            store: Mutex::new(MemChallengeStore::new(CHALLENGE_CAPACITY, ttl)),
            opened: Mutex::new(HashMap::new()),
            worker_exe,
            time: d.time,
            device_ttl_ms: d.device_ttl_ms,
            service_ttl_ms: d.service_ttl_ms,
            admitted: Mutex::new(HashMap::new()),
            floors: Mutex::new(DeviceFloors::default()),
        })),
    })
}

/// An admission request in the development mode: an `MK` session makes `OpenChallenge` and `SubmitEvidence`, an
/// agent-leaf session `RequestServiceAdmission` (XO ruling (i)); every other pairing is `ID_ROLE_MISMATCH`.
pub(super) async fn admission(state: Arc<State>, caller: &Caller, m: Message) -> Message {
    match (m, &caller.kind) {
        (Message::OpenChallenge(r), CallerKind::Mk(_, pin)) => {
            open_challenge(&state, caller, pin, &r)
        }
        (Message::SubmitEvidence(r), CallerKind::Mk(mk, pin)) => {
            submit_evidence(state, caller, mk.clone(), pin, r).await
        }
        (Message::ServiceAdmission(r), CallerKind::Agent) => {
            request_service_admission(state, caller, r).await
        }
        _ => refusal(IdCode::RoleMismatch),
    }
}

/// The associated `MK` key epoch of `node`; `None` when it is not associated (or the lock is poisoned: fail closed).
fn epoch_of(state: &State, node: &[u8; 16]) -> Option<u64> {
    state.epochs.read().ok()?.get(node).copied()
}

/// The key epoch an `MK` session acts at: its node's associated epoch, only while the pin the handshake authenticated
/// is still an approved association. `None` (fail closed) when an approved rotation replaced the pin, or on a poisoned
/// lock. [`super::reload_associations`] replaces the pins under the `epochs` write lock, so this read sees the pins and
/// the epochs of one reload.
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
    let Some(dev) = state.dev() else {
        return refusal(IdCode::VerifierOverloaded);
    };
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
    let Some(now) = dev.time.now_ms() else {
        return refusal(IdCode::TimeUntrusted);
    };
    {
        let Ok(mut opened) = dev.opened.lock() else {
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
    // (S5.4 P4) a challenge declaring a platform change (the agent's Boot after every start, an update, a firmware
    // change, a replacement) is recorded before it is issued: from here on only a device decision drawn after it admits
    // a service (SEAM-13 INV-ID-47)
    if DeviceFloors::is_change(purpose) {
        let recorded = state.feed.lock().ok().and_then(|mut f| {
            let g = f.draw(now);
            dev.floors.lock().ok().map(|mut c| c.raise(caller.node, g))
        });
        if recorded.is_none() {
            return refusal(IdCode::VerifierOverloaded);
        }
        tracing::info!(
            node = %super::hex(&caller.node),
            purpose = purpose.code(),
            "verifier.api: platform change declared: the node's earlier device decisions admit no service"
        );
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
    let issued = match dev.store.lock() {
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
    let Some(dev) = state.dev() else {
        return refusal(IdCode::VerifierOverloaded);
    };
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
    let Some(now) = dev.time.now_ms() else {
        return refusal(IdCode::TimeUntrusted);
    };
    // SEAM-13 INV-ID-06: the challenge is consumed here, whatever the worker answers.
    let taken = match dev.store.lock() {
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
    let exe = dev.worker_exe.clone();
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
            not_after_ms: now.saturating_add(dev.device_ttl_ms),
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
        Ok(decision) => {
            // (S5.4 P4) SEAM-13 INV-ID-47: the new decision supersedes every earlier one of the node for service
            // admission, whatever the challenge's purpose; raised under the feed lock before the decision leaves
            let raised = state.feed.lock().ok().and_then(|_feed| {
                dev.floors
                    .lock()
                    .ok()
                    .map(|mut c| c.raise(caller.node, generation))
            });
            if raised.is_none() {
                return refusal(IdCode::VerifierOverloaded);
            }
            Message::Decision(SubmitEvidenceResponse { decision })
        }
        Err(e) => refusal(e.code()),
    }
}

/// (S5.4 P4) [`DeviceFloors::check`] of `node`'s device decision at `generation`, logged when refused. The caller holds
/// the feed lock (the floors are written only under it).
fn device_floor(dev: &Dev, node: &[u8; 16], generation: u64) -> Result<(), IdCode> {
    let r = match dev.floors.lock() {
        Ok(c) => c.check(node, generation),
        Err(_) => Err(IdCode::VerifierOverloaded),
    };
    if let Err(code) = r {
        tracing::warn!(
            node = %super::hex(node),
            code = code.as_str(),
            "verifier.api: service admission refused: the device decision is not the node's latest (a newer decision \
             or a declared platform change superseded it); a fresh device admission is due"
        );
    }
    r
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
    let Some(dev) = state.dev() else {
        return refusal(IdCode::VerifierOverloaded);
    };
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
    // (S5.4 P4) SEAM-13 INV-ID-47: only the node's latest device decision admits a service, never one from before a
    // newer decision or a declared platform change; read under the feed lock (checked again where the decision is
    // signed), and before the retry memory, so a retry made on the old decision is refused too
    let current = match state.feed.lock() {
        Ok(_feed) => device_floor(dev, &caller.node, device.common.generation),
        Err(_) => Err(IdCode::VerifierOverloaded),
    };
    if let Err(code) = current {
        return refusal(code);
    }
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
    let exe = dev.worker_exe.clone();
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
        let admitted = dev.admitted.lock().ok()?;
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
    let leaf = match dev.root.issue_admitted(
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
        dev.service_ttl_ms,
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
                // SEAM-13 §3.10 key 36 (card row 47 run 2): `Pool`, as provision-identity issues. The verifier names no
                // namespace (no requester-supplied scope, OD-ID-17); the peer expands `Pool` to the assignments of
                // this decision's own node only (storage `authorized_peer`). `Explicit([])` authorized nothing, so a
                // verifier-admitted lb's every request was refused `DM_OWNERSHIP`.
                namespaces: NamespaceScope::Pool,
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
        let Ok(mut admitted) = dev.admitted.lock() else {
            return refusal(IdCode::VerifierOverloaded);
        };
        // (S5.4 P4) a newer device decision or a declared change since the check above (one lock with the decision)
        if let Err(code) = device_floor(dev, &caller.node, device.common.generation) {
            return refusal(code);
        }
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

    use super::super::{ArgsError, ModeArgs, parse_args};
    use super::*;
    use aws_lc_rs::signature::ECDSA_P256_SHA256_FIXED_SIGNING;
    use nv_stx_identity::decision::SelfApprovalGuard;
    use nv_stx_identity::decision::signer::AdmissionSigner;
    use nv_stx_identity::node::NodeFingerprint;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    const TD: &str = "dev-0123456789abcdef";

    /// The development mode's arguments out of a command line that must select it.
    fn dev_args(a: &[&str]) -> Result<DevArgs, ArgsError> {
        parse_args(&s(a)).map(|a| match a.mode {
            ModeArgs::Development(d) => d,
            ModeArgs::Production { .. } => panic!("--dir selects the development mode"),
        })
    }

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

    /// The development command line (`--dir`) and the default port, as before S5.4 slice 3: `--dir` selects the
    /// development mode, which needs no journal, member key or leaf file. DENY: a wildcard address; a production leaf
    /// file beside `--dir` (one mode per run).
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
        assert!(matches!(
            parse_args(&base("127.0.0.1")).unwrap().mode,
            ModeArgs::Development(ref d) if d.dir == std::path::Path::new("/d")
        ));
        for flag in ["--tls-chain", "--tls-key"] {
            let mut a = base("127.0.0.1");
            a.extend(s(&[flag, "/x"]));
            assert!(
                matches!(parse_args(&a), Err(ArgsError::Usage(e)) if e.contains(flag)),
                "{flag}"
            );
        }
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
                dev_args(&a).map(|a| {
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
